from dataclasses import dataclass
import hashlib
import os
import re
from typing import Literal, Optional
import uuid

from ..core.sdkclient import sdkclient
from ..model.error import PanicError
from .constants import TW_HEADERS, TW_USE_SYSTEM_PROXY
from .crypto import initial_sid


_PLACEHOLDER_UDID = '00000000-0000-0000-0000-000000000000'
InputKind = Literal['credentials', 'transfer', 'invalid']


@dataclass(frozen=True)
class TwCredentials:
    short_udid: str
    udid: str
    viewer_id: str
    server_id: int

    def password_field(self) -> str:
        return f'{self.udid}:{self.viewer_id}:{self.server_id}'


def parse_credentials(username: str, password: str) -> TwCredentials:
    raw_password = (password or '').strip()
    viewer_id = ''
    server_id = 0

    parts = raw_password.split(':')
    if len(parts) == 3:
        raw_udid, viewer_id, raw_server_id = parts
        if not raw_server_id.isdigit():
            raise ValueError('台服 TW_SERVER_ID 必须是 1、2、3 或 4')
        server_id = int(raw_server_id)
    elif len(parts) == 2:
        raw_udid, viewer_id = parts
    else:
        raise ValueError(
            '台服需要 VIEWER_ID；请将密码填写为 UDID:VIEWER_ID:TW_SERVER_ID'
        )

    viewer_id = viewer_id.strip()
    if not viewer_id or not viewer_id.isdigit() or len(viewer_id) > 20:
        raise ValueError(
            '台服需要有效的 VIEWER_ID（数字）；请将密码填写为 UDID:VIEWER_ID:TW_SERVER_ID'
        )

    try:
        udid = str(uuid.UUID(raw_udid.strip().lower()))
    except (ValueError, AttributeError) as ex:
        raise ValueError('台服 UDID 必须是 32 位或带横线的 36 位 UUID') from ex

    short_udid = (username or '').strip()
    if not short_udid:
        raise ValueError('台服 SHORT_UDID 不能为空')
    if not short_udid.isdigit() or len(short_udid) > 20:
        raise ValueError('台服 SHORT_UDID 必须是 1 至 20 位数字')

    if not server_id:
        inferred = int(viewer_id[0])
        server_id = inferred if inferred in (1, 2, 3, 4) else 0
    if server_id not in (1, 2, 3, 4):
        raise ValueError('台服 TW_SERVER_ID 必须是 1、2、3 或 4')

    return TwCredentials(
        short_udid=short_udid,
        udid=udid,
        viewer_id=viewer_id,
        server_id=server_id,
    )


def classify_input(username: str, password: str) -> InputKind:
    usr = (username or '').strip()
    pwd = (password or '').strip()
    if ':' in pwd:
        return 'credentials'
    if re.fullmatch(r'\d{10}', usr) and 8 <= len(pwd) <= 16:
        return 'transfer'
    return 'invalid'


def api_roots_for_server(server_id: int) -> list[str]:
    override_root = os.getenv('AUTOPCR_TW_API_ROOT', '').strip()
    primary = (
        'https://api-pc.so-net.tw/'
        if server_id == 1
        else 'https://api5-pc.so-net.tw/'
    )
    roots: list[str] = []
    for root in (override_root, primary):
        if root:
            normalized = root.rstrip('/') + '/'
            if normalized not in roots:
                roots.append(normalized)
    return roots


class twsdkclient(sdkclient):
    """Credential holder for Taiwan accounts. Never raises in __init__."""

    is_tw: bool = True

    def __init__(self, info, *args, **kwargs):
        super().__init__(info, *args, **kwargs)
        self.error: Optional[str] = None
        self.app_version = str(TW_HEADERS['APP-VER'])
        self.use_system_proxy = TW_USE_SYSTEM_PROXY

        usr = (info.username or '').strip()
        pwd = (info.password or '').strip()
        kind = classify_input(usr, pwd)
        try:
            if kind == 'transfer':
                raise ValueError(
                    '这是引继码/密码，请在网页编辑并保存该账号一次以完成引继'
                )
            creds = parse_credentials(usr, pwd)
            self.udid = creds.udid
            self.short_udid = creds.short_udid
            self.viewer_id = creds.viewer_id
            self.server_id = creds.server_id
        except ValueError as ex:
            self.error = str(ex)
            self.udid = _PLACEHOLDER_UDID
            self.short_udid = '0'
            self.viewer_id = '0'
            self.server_id = 1

        self.apiroots = api_roots_for_server(self.server_id)

    async def login(self):
        if self.error:
            raise PanicError(f'台服凭据无效：{self.error}')
        return self.viewer_id, ''

    def header(self):
        headers = dict(TW_HEADERS)
        headers['APP-VER'] = self.app_version
        if not headers['DEVICE-ID']:
            headers['DEVICE-ID'] = hashlib.md5(
                self.udid.encode('utf-8')
            ).hexdigest()
        headers['SID'] = initial_sid(self.viewer_id, self.udid)
        return headers

    @property
    def apiroot(self) -> str:
        return self.apiroots[0]

    @property
    def platform_id(self) -> str:
        return '2'

    @property
    def reskey(self) -> str:
        return ''

    @property
    def account(self) -> str:
        if self.error:
            digest = hashlib.md5(
                (
                    (self._account.username or '')
                    + ':'
                    + (self._account.password or '')
                ).encode('utf-8')
            ).hexdigest()
            return f'tw-invalid:{digest}'
        return f'tw:{self.server_id}:{self.viewer_id}:{self.id[:12]}'

    @property
    def id(self) -> str:
        return hashlib.md5(
            (
                f'tw:{self.server_id}:{self.viewer_id}:'
                f'{self.short_udid}:{self.udid}'
            ).encode('utf-8')
        ).hexdigest()

    @property
    def pool_client_cls(self):
        from .client import TwPoolClientWrapper

        return TwPoolClientWrapper
