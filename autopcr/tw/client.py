from asyncio import sleep
from base64 import b64encode
from contextvars import ContextVar
import json
import time
from typing import Any, Dict, TypeVar

from zhconv import convert

from ..constants import DEBUG_LOG, MAX_API_RUNNING
from ..core.apiclient import ApiException, NetworkException, apiclient
from ..core.clientpool import PoolClientWrapper
from ..core.sessionmgr import sessionmgr
from ..model.error import PanicError
from ..model.modelbase import Request, Response, ResponseBase
from ..model.requests import HomeIndexRequest
from ..util import aiorequests, freqlimiter
from ..util.logger import instance as logger
from .constants import TW_API_CALL_INTERVAL, TW_DAILY_API_CALL_INTERVAL
from .crypto import (
    create_key,
    decrypt_response,
    encode_identifier,
    encrypt as tw_encrypt,
    initial_sid,
    iv_for,
    make_param,
    pack_body,
    redact,
)
from .region import REGION_TW, reset_region, set_region
from .session import TwSessionMgr


TResponse = TypeVar('TResponse', bound=ResponseBase, covariant=True)

dungeon_type: ContextVar[int] = ContextVar('tw_dungeon_type', default=1)
daily_calls: ContextVar[bool] = ContextVar('tw_daily_calls', default=False)


def _known_campaign_ids():
    try:
        from ..db.database import db

        return set(db.get(REGION_TW).campaign_schedule.keys())
    except Exception:
        return None


# Only these endpoints carry campaign_list as List[int] (campaign ids).
# travel/* responses reuse the name for List[TravelCampaignInfo] (dicts).
_CAMPAIGN_ID_LIST_PATHS = frozenset({'load/index', 'load/next_day_index'})


def _filter_unknown_campaigns(data: Dict[str, Any]) -> None:
    campaigns = data.get('campaign_list')
    if not isinstance(campaigns, list) or not campaigns:
        return
    if not all(
        isinstance(cid, int) and not isinstance(cid, bool) for cid in campaigns
    ):
        return
    known = _known_campaign_ids()
    if known is None:
        return
    dropped = [cid for cid in campaigns if cid not in known]
    if dropped:
        logger.warning('忽略台服数据库中尚不存在的活动: %s', dropped)
        data['campaign_list'] = [cid for cid in campaigns if cid in known]


def _normalize_dungeon(target: Dict[str, Any], target_type: int) -> None:
    area_list = target.get('enter_area_info_list')
    if isinstance(area_list, list):
        area_id = 0
        for entry in area_list:
            if isinstance(entry, dict) and entry.get('dungeon_type') == target_type:
                area_id = entry.get('dungeon_area_id') or 0
                break
        target['enter_area_id'] = area_id

    counts = target.get('rest_challenge_count')
    tw_format = isinstance(area_list, list) or (
        isinstance(counts, list)
        and any(isinstance(i, dict) and 'dungeon_type' in i for i in counts)
    )
    if isinstance(counts, list) and tw_format:
        match = next(
            (
                i
                for i in counts
                if isinstance(i, dict) and i.get('dungeon_type') == target_type
            ),
            None,
        )
        if match is None:
            match = {'dungeon_type': target_type, 'count': 0}
        target['rest_challenge_count'] = [match, *[i for i in counts if i is not match]]


def normalize_response(request: Request, obj: Any) -> Any:
    """Normalize TW response quirks before upstream Pydantic validation."""
    if not isinstance(obj, dict):
        return obj
    data = obj.get('data')
    if not isinstance(data, dict):
        return obj

    path = request.url.lstrip('/').split('?', 1)[0]
    if path in _CAMPAIGN_ID_LIST_PATHS:
        _filter_unknown_campaigns(data)

    target_type = dungeon_type.get()
    _normalize_dungeon(data, target_type)
    dungeon_info = data.get('dungeon_info')
    if isinstance(dungeon_info, dict):
        _normalize_dungeon(dungeon_info, target_type)

    if path == 'home/index':
        if data.get('talent_quest_area_info') is None:
            data['talent_quest_area_info'] = []
        if data.get('cleared_talent_quest_id_list') is None:
            data['cleared_talent_quest_id_list'] = []

    return obj


class TwPoolClientWrapper(PoolClientWrapper):
    """PoolClientWrapper subclass implementing the Taiwan wire protocol."""

    def __init__(self, pool, sdk):
        super().__init__(pool, sdk)
        self.servers = list(sdk.apiroots)
        self.active_server = 0
        self.viewer_id = int(sdk.viewer_id or 0)
        self.uid = sdk.account
        self.tw_battlepass_info = {}
        self._tw_last_call = 0.0

    def register(self, component):
        if type(component) is sessionmgr:
            component = TwSessionMgr(component.sdk)
            self.session = component
        return super().register(component)

    @property
    def _sdk(self):
        return self.session.sdk

    async def request(self, request: Request[TResponse]) -> TResponse:
        async with self._lck:
            if request is not None:
                interval = (
                    TW_DAILY_API_CALL_INTERVAL
                    if daily_calls.get()
                    else TW_API_CALL_INTERVAL
                )
                wait = interval - (time.monotonic() - self._tw_last_call)
                if wait > 0:
                    await sleep(wait)
            try:
                return await self._request_internal(request)
            finally:
                if request is not None:
                    self._tw_last_call = time.monotonic()

    @freqlimiter.RunningLimiter(MAX_API_RUNNING)
    async def _request_internal(self, request: Request[TResponse]) -> TResponse:
        if not request:
            return None
        sdk = self._sdk
        logger.info(
            f'{self.user_name} requested {request.__class__.__name__} at /{request.url}'
        )

        key = create_key()
        iv = iv_for(sdk.udid)
        payload = request.model_dump(by_alias=True, exclude_none=True)
        viewer_id = str(self.viewer_id or sdk.viewer_id)

        payload['viewer_id'] = b64encode(
            tw_encrypt(viewer_id.encode('utf-8'), key, iv)
        ).decode('ascii')
        payload['tw_server_id'] = str(sdk.server_id)

        request_data, packed = pack_body(payload, key, iv)
        self._headers['PARAM'] = make_param(
            sdk.udid, request.url, packed, viewer_id
        )
        self._headers['SHORT-UDID'] = encode_identifier(sdk.short_udid)

        urlroot = self.servers[self.active_server]
        url = urlroot.rstrip('/') + '/' + request.url.lstrip('/')
        transport_options: Dict[str, Any] = {}
        if not getattr(sdk, 'use_system_proxy', False):
            transport_options['proxies'] = {'http': '', 'https': ''}

        try:
            resp = await aiorequests.post(
                url,
                data=request_data,
                headers=self._headers,
                timeout=10,
                **transport_options,
            )
            if resp.status_code != 200:
                raise NetworkException

            raw_content = await resp.content
            apiclient._local_time = time.time()
            response0, _ = decrypt_response(raw_content, iv)
        except Exception as ex:
            self.active_server = (self.active_server + 1) % len(self.servers)
            raise NetworkException from ex

        response1 = apiclient._no_null_key(response0)
        response1 = normalize_response(request, response1)

        if DEBUG_LOG:
            with open('req.log', 'a') as fp:
                fp.write(
                    f'{self.user_name} requested {request.__class__.__name__} at /{request.url}\n'
                )
                fp.write(json.dumps(redact(self._headers), indent=4, ensure_ascii=False) + '\n')
                fp.write(
                    json.dumps(
                        redact(json.loads(request.model_dump_json(by_alias=True))),
                        indent=4,
                        ensure_ascii=False,
                    )
                    + '\n'
                )
                fp.write(f'response from {urlroot}\n')
                fp.write(json.dumps(redact(dict(resp.headers)), indent=4, ensure_ascii=False) + '\n')
                fp.write(json.dumps(redact(response0), indent=4, ensure_ascii=False) + '\n')

        cls = request.response_type
        region_token = set_region(REGION_TW)
        try:
            response: Response[TResponse] = Response[cls].model_validate(response1)
        finally:
            reset_region(region_token)

        if response.data_headers.servertime:
            apiclient._server_time = response.data_headers.servertime
        else:
            apiclient._server_time = apiclient._local_time

        headers_raw = response0.get('data_headers', {}) if isinstance(response0, dict) else {}
        required_res_ver = headers_raw.get('required_res_ver')
        if required_res_ver:
            ver_text = str(required_res_ver)
            self._headers['RES-VER'] = (
                ver_text.zfill(8) if ver_text.isdigit() else ver_text
            )

        if response.data_headers.viewer_id:
            self.viewer_id = int(response.data_headers.viewer_id)
            self._headers['SID'] = initial_sid(self.viewer_id, sdk.udid)

        if (
            isinstance(request, HomeIndexRequest)
            and response.data
            and response.data.battlepass_info_list is not None
        ):
            self.tw_battlepass_info = {
                info.season_id: info
                for info in response.data.battlepass_info_list
            }

        if response.data and response.data.server_error:
            err = response.data.server_error
            message = convert(err.message or '', 'zh-hans')
            if '维护' in message:
                try:
                    maint = response.data.maintenance_message
                    if maint:
                        message = convert(maint, 'zh-hans')
                except Exception:
                    pass

            logger.error(
                f'pcrclient: /{request.url} api failed={response.data_headers.result_code} {err}'
            )
            logger.error(
                f'{self.user_name} requested {request.__class__.__name__} at /{request.url}\n'
            )
            logger.error(json.dumps(redact(self._headers), indent=4, ensure_ascii=False) + '\n')
            logger.error(
                json.dumps(
                    redact(json.loads(request.model_dump_json(by_alias=True))),
                    indent=4,
                    ensure_ascii=False,
                )
                + '\n'
            )
            logger.error(f'response from {urlroot}\n')
            logger.error(json.dumps(redact(dict(resp.headers)), indent=4, ensure_ascii=False) + '\n')
            logger.error(json.dumps(redact(response0), indent=4, ensure_ascii=False) + '\n')

            if response.data_headers.result_code == 203:
                raise PanicError(f'{message}')

            if '回到标题画面' in message or '回到标题界面' in message:
                await self.logout()

            raise ApiException(
                message,
                err.status,
                response.data_headers.result_code,
            )

        return response.data
