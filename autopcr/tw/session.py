from ..core.apiclient import ApiException
from ..core.base import RequestHandler
from ..core.sessionmgr import sessionmgr
from ..model.enums import eMissionStatusType
from ..model.error import PanicError
from ..model.requests import (
    CheckAgreementRequest,
    DailyTaskTopRequest,
    HomeIndexRequest,
    LoadIndexRequest,
)
from ..util.logger import instance as logger
from .protocol import TwCheckGameStartRequest


class TwSessionMgr(sessionmgr):
    """Login flow for So-net Taiwan accounts."""

    async def _login(self, next: RequestHandler):
        if self.sdk.error:
            raise PanicError(f'台服凭据无效：{self.sdk.error}')

        self._container.pool._on_sdk_login(self._container)
        try:
            await next.request(CheckAgreementRequest())

            game_start = await next.request(TwCheckGameStartRequest())
            if getattr(game_start, 'bundle_ver', None):
                self._container._headers['BUNDLE-VER'] = str(
                    game_start.bundle_ver
                )
            if not game_start.now_tutorial:
                raise PanicError('账号未完成教程')

            try:
                from .db import ensure_loaded

                await ensure_loaded(self._container._headers.get('RES-VER'))
            except Exception:
                logger.exception('台服数据库加载失败，继续登录')

            req = LoadIndexRequest()
            req.carrier = 'Android'
            load_index = await next.request(req)
            self.session_expire_time = (
                load_index.daily_reset_time
                or self._container.time + 24 * 60 * 60
            )

            req = HomeIndexRequest()
            req.message_id = 1
            req.gold_history = 0
            req.is_first = 1
            req.tips_id_list = []
            resp = await next.request(req)

            if resp.quest_list and any(
                quest.quest_id == 11008001
                and quest.result_type == eMissionStatusType.AlreadyReceive
                for quest in resp.quest_list
            ):
                req = DailyTaskTopRequest()
                req.setting_alchemy_count = 1
                req.is_check_by_term_normal_gacha = 0
                await next.request(req)

            self._logged = True
            try:
                from .transfer import clear_pending_for

                clear_pending_for(self.sdk.udid)
            except Exception:
                pass
        except ApiException as ex:
            if any(word in str(ex) for word in ('维护', '維護')):
                raise PanicError(str(ex)) from ex
            raise PanicError(f'台服登录失败，请检查凭证和区服：{ex}') from ex
        finally:
            await self.sdk.invoke_post_login()
