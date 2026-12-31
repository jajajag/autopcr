"""Taiwan transfer-code device registration and account rebinding."""

import argparse
import asyncio
from base64 import b64encode
from dataclasses import dataclass, field
from hashlib import md5, sha256
import json
import os
import re
import time
from typing import Any, Dict, Optional
import uuid

import aiohttp
from zhconv import convert

from ..constants import CACHE_DIR
from .constants import TW_CARRIER, TW_HEADERS, TW_USE_SYSTEM_PROXY
from .crypto import (
    create_key,
    decrypt_response,
    encode_identifier,
    encrypt,
    initial_sid,
    iv_for,
    make_param,
    pack_body,
    password_hash,
)
from .sdk import TwCredentials, api_roots_for_server


PENDING_DIR = os.path.join(CACHE_DIR, 'tw_transfer')
_UDID_HEADER_PATHS = frozenset({
    'tool/check_agreement',
    'tool/signup',
})
_CODE_LOCKS: Dict[str, asyncio.Lock] = {}


class TransferError(Exception):
    """Raised when TW transfer-code registration or rebinding fails."""


@dataclass
class _TransferState:
    udid: str
    server_id: int
    viewer_id: int = 0
    short_udid: str = '0'
    sid: str = ''
    headers: Dict[str, str] = field(default_factory=lambda: dict(TW_HEADERS))


def _resolve_server_id(code: str, server_id: Optional[int]) -> int:
    if server_id is None:
        if not code or not code[0].isdigit():
            raise TransferError('无法从引继码推断区服，请指定 --server（1-4）')
        server_id = int(code[0])
    if server_id not in (1, 2, 3, 4):
        raise TransferError('台服区服 TW_SERVER_ID 必须是 1、2、3 或 4')
    return server_id


def _validate_code_and_password(
    code: str, raw_password: Optional[str], *, require_password: bool = True
) -> tuple[str, str]:
    clean_code = (code or '').strip()
    if not re.fullmatch(r'\d{10}', clean_code):
        raise TransferError('台服引继码必须是 10 位数字')
    clean_pwd = (raw_password or '').strip()
    if require_password and not (8 <= len(clean_pwd) <= 16):
        raise TransferError('台服引继密码长度必须是 8 至 16 位')
    return clean_code, clean_pwd


def _pending_path(code: str) -> str:
    digest = sha256(code.encode('utf-8')).hexdigest()[:16]
    return os.path.join(PENDING_DIR, f'{digest}.json')


def _read_pending(code: str) -> Optional[Dict[str, Any]]:
    path = _pending_path(code)
    if not os.path.exists(path):
        return None
    with open(path, 'r', encoding='utf-8') as fp:
        data = json.load(fp)
    return data if isinstance(data, dict) else None


def _write_pending(code: str, data: Dict[str, Any]) -> str:
    os.makedirs(PENDING_DIR, exist_ok=True)
    path = _pending_path(code)
    temp_path = f'{path}.{os.getpid()}.{uuid.uuid4().hex}.tmp'
    try:
        with open(temp_path, 'w', encoding='utf-8') as fp:
            json.dump(data, fp, ensure_ascii=False)
        os.replace(temp_path, path)
    finally:
        try:
            os.remove(temp_path)
        except FileNotFoundError:
            pass
    return path


def clear_pending_for(udid: str) -> int:
    """Remove pending transfer records matching ``udid`` after successful login."""
    if not udid or not os.path.isdir(PENDING_DIR):
        return 0
    removed = 0
    target = str(udid).strip().lower()
    for name in os.listdir(PENDING_DIR):
        if not name.endswith('.json'):
            continue
        path = os.path.join(PENDING_DIR, name)
        try:
            with open(path, 'r', encoding='utf-8') as fp:
                data = json.load(fp)
            if isinstance(data, dict) and str(data.get('udid', '')).strip().lower() == target:
                os.remove(path)
                removed += 1
        except (OSError, ValueError):
            continue
    return removed


def _build_headers(state: _TransferState, path: str, packed: bytes) -> Dict[str, str]:
    clean_path = path.lstrip('/')
    headers = dict(state.headers)
    if not headers.get('DEVICE-ID'):
        headers['DEVICE-ID'] = md5(state.udid.encode('utf-8')).hexdigest()
    headers['SHORT-UDID'] = encode_identifier(str(state.short_udid))
    headers['PARAM'] = make_param(state.udid, clean_path, packed, state.viewer_id)
    if state.sid:
        headers['SID'] = state.sid
    else:
        headers.pop('SID', None)
    if clean_path in _UDID_HEADER_PATHS:
        headers['UDID'] = encode_identifier(state.udid)
    else:
        headers.pop('UDID', None)
    return headers


def _update_res_ver(state: _TransferState, data_headers: Dict[str, Any]) -> None:
    required_res_ver = data_headers.get('required_res_ver')
    if required_res_ver:
        ver_text = str(required_res_ver)
        state.headers['RES-VER'] = (
            ver_text.zfill(8) if ver_text.isdigit() else ver_text
        )


def _extract_error_message(obj: Dict[str, Any]) -> str:
    data = obj.get('data')
    if isinstance(data, dict):
        err = data.get('server_error')
        if isinstance(err, dict):
            msg = err.get('message') or ''
            if msg:
                return convert(str(msg), 'zh-hans')
    return ''


async def _post(
    session: aiohttp.ClientSession,
    state: _TransferState,
    path: str,
    extra_payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    clean_path = path.lstrip('/')
    urlroot = api_roots_for_server(state.server_id)[0]
    url = urlroot.rstrip('/') + '/' + clean_path

    key = create_key()
    iv = iv_for(state.udid)
    payload: Dict[str, Any] = dict(extra_payload or {})
    payload['viewer_id'] = b64encode(
        encrypt(str(state.viewer_id).encode('utf-8'), key, iv)
    ).decode('ascii')
    payload['tw_server_id'] = str(state.server_id)

    body, packed = pack_body(payload, key, iv)
    headers = _build_headers(state, clean_path, packed)

    try:
        async with session.post(url, data=body, headers=headers) as resp:
            if resp.status != 200:
                raise TransferError(f'/{clean_path} HTTP {resp.status}')
            raw = await resp.read()
    except TransferError:
        raise
    except Exception as ex:
        raise TransferError(f'/{clean_path} 网络错误：{ex}') from ex

    try:
        obj, _ = decrypt_response(raw, iv)
    except Exception as ex:
        raise TransferError(f'/{clean_path} 响应解密失败：{ex}') from ex

    data_headers = obj.get('data_headers') or {}
    _update_res_ver(state, data_headers)

    sid = data_headers.get('sid')
    if sid:
        state.sid = str(sid)

    result_code = data_headers.get('result_code')
    if result_code != 1:
        msg = _extract_error_message(obj)
        detail = f' {msg}' if msg else ''
        raise TransferError(f'/{clean_path} result_code={result_code}{detail}')

    return obj


async def _ensure_identity(
    session: aiohttp.ClientSession, code: str, server_id: int
) -> tuple[_TransferState, Dict[str, Any]]:
    pending = _read_pending(code)
    if pending and pending.get('udid') and pending.get('short_udid'):
        saved_server = int(pending.get('server_id') or server_id)
        viewer_id = int(pending.get('signup_viewer_id') or 0)
        state = _TransferState(
            udid=str(pending['udid']),
            server_id=saved_server,
            viewer_id=viewer_id,
            short_udid=str(pending['short_udid']),
            sid=initial_sid(viewer_id, str(pending['udid'])) if viewer_id else '',
        )
        return state, pending

    udid = str(uuid.uuid4())
    state = _TransferState(udid=udid, server_id=server_id)

    agree_obj = await _post(session, state, 'tool/check_agreement')
    agree_data = agree_obj.get('data') or {}
    agreement_ver = int(agree_data['agreement_ver'])
    policy_ver = int(agree_data['policy_ver'])

    signup_obj = await _post(
        session,
        state,
        'tool/signup',
        {
            'carrier': TW_CARRIER,
            'agreement_ver': agreement_ver,
            'policy_ver': policy_ver,
        },
    )
    dh = signup_obj.get('data_headers') or {}
    returned_udid = dh.get('udid')
    if returned_udid and str(returned_udid).strip().lower() != udid.lower():
        raise TransferError('tool/signup 返回的 UDID 与本地生成不一致')

    viewer_id = int(dh['viewer_id'])
    short_udid = str(int(dh['short_udid']))
    state.viewer_id = viewer_id
    state.short_udid = short_udid
    if not state.sid:
        state.sid = initial_sid(viewer_id, udid)

    pending = {
        'udid': udid,
        'short_udid': short_udid,
        'signup_viewer_id': viewer_id,
        'server_id': server_id,
        'created_at': int(time.time()),
    }
    _write_pending(code, pending)
    return state, pending


async def _fetch_preview(
    session: aiohttp.ClientSession,
    state: _TransferState,
    code: str,
    raw_password: str,
) -> Dict[str, Any]:
    hashed_password = password_hash(raw_password)
    obj = await _post(
        session,
        state,
        'account/get_by_transition_code',
        {
            'input_viewer_id': int(code),
            'password': hashed_password,
        },
    )
    data = obj.get('data') or {}
    return {
        'chained_viewer_id': int(data['chained_viewer_id']),
        'password': data.get('password') or hashed_password,
        'name': data.get('name', ''),
        'team_level': data.get('team_level'),
        'tutorial_flag': data.get('tutorial_flag'),
    }


def _make_session() -> aiohttp.ClientSession:
    return aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=20),
        trust_env=TW_USE_SYSTEM_PROXY,
    )


async def preview(
    code: str, password: str, server_id: Optional[int] = None
) -> Dict[str, Any]:
    clean_code, clean_pwd = _validate_code_and_password(code, password)
    resolved_server = _resolve_server_id(clean_code, server_id)
    async with _make_session() as session:
        state, _ = await _ensure_identity(session, clean_code, resolved_server)
        return await _fetch_preview(session, state, clean_code, clean_pwd)


async def bind(
    code: str, password: str, server_id: Optional[int] = None
) -> TwCredentials:
    clean_code, clean_pwd = _validate_code_and_password(code, password)
    resolved_server = _resolve_server_id(clean_code, server_id)
    lock = _CODE_LOCKS.setdefault(clean_code, asyncio.Lock())
    async with lock:
        pending_file = _pending_path(clean_code)
        async with _make_session() as session:
            state, pending = await _ensure_identity(
                session, clean_code, resolved_server
            )
            info = await _fetch_preview(session, state, clean_code, clean_pwd)
            pending['chained_viewer_id'] = info['chained_viewer_id']
            _write_pending(clean_code, pending)

            # Never retry chain_by_transition_code automatically.
            try:
                chain_obj = await _post(
                    session,
                    state,
                    'account/chain_by_transition_code',
                    {
                        'connect_type': 4,
                        'input_viewer_id': info['chained_viewer_id'],
                        'password': info['password'],
                    },
                )
            except TransferError as ex:
                raise TransferError(
                    f'{ex}（未自动重试；如已绑定，请检查 {pending_file} 并使用 --recover 恢复）'
                ) from ex

            chain_data = chain_obj.get('data') or {}
            viewer_id = int(
                chain_data.get('chained_viewer_id', info['chained_viewer_id'])
            )
            return TwCredentials(
                short_udid=str(state.short_udid),
                udid=state.udid,
                viewer_id=str(viewer_id),
                server_id=state.server_id,
            )


def _recover_from_pending(code: str) -> TwCredentials:
    clean_code, _ = _validate_code_and_password(
        code, None, require_password=False
    )
    pending = _read_pending(clean_code)
    if not pending:
        raise TransferError(f'未找到引继码对应的 pending 文件：{_pending_path(clean_code)}')
    viewer_id = pending.get('chained_viewer_id')
    if not viewer_id:
        raise TransferError('pending 文件中尚无 chained_viewer_id，无法确认是否已换绑')
    return TwCredentials(
        short_udid=str(pending['short_udid']),
        udid=str(pending['udid']),
        viewer_id=str(int(viewer_id)),
        server_id=int(pending['server_id']),
    )


def _format_tsv(alias: str, creds: TwCredentials) -> str:
    return '\t'.join((alias, creds.short_udid, creds.password_field(), '台服'))


def main() -> int:
    parser = argparse.ArgumentParser(
        description='TW Princess Connect transfer-code preview / bind tool.'
    )
    parser.add_argument('--code', required=True, help='10-digit transfer code')
    parser.add_argument('--password', help='8-16 char transfer password')
    parser.add_argument('--server', type=int, choices=(1, 2, 3, 4))
    parser.add_argument('--confirm', action='store_true', help='Actually rebind account')
    parser.add_argument('--recover', action='store_true', help='Recover TSV from pending file')
    parser.add_argument('--alias', default='台服账号')
    args = parser.parse_args()

    if args.recover:
        creds = _recover_from_pending(args.code)
        print(_format_tsv(args.alias, creds))
        print('提醒：原设备登录态可能已被顶掉，引继密码可能需要在游戏内重新设置。')
        return 0

    if not args.password:
        parser.error('--password is required unless --recover is used')

    if not args.confirm:
        info = asyncio.run(preview(args.code, args.password, args.server))
        print(
            f"预览成功：昵称={info['name']} 等级={info['team_level']} "
            f"教程完成={info['tutorial_flag']}"
        )
        print('如需真实执行引继（会顶掉原设备登录态），请加上 --confirm 参数。')
        return 0

    creds = asyncio.run(bind(args.code, args.password, args.server))
    print(_format_tsv(args.alias, creds))
    print('提醒：原设备登录态已被顶掉，引继密码可能需要重新设置；请立即保存上面这行凭据。')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
