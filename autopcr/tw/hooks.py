from contextvars import ContextVar
from typing import Optional

from ..util.logger import instance as logger
from .constants import TWSDK
from .region import REGION_CN, REGION_TW, reset_region, set_region


_INSTALLED = False


def install() -> None:
    """Register TW channel, SDK, module overrides, and account migration."""
    global _INSTALLED
    if _INSTALLED:
        return

    from ..constants import CHANNEL_OPTION
    from ..module.modulebase import Module
    from ..module.modules import daily_modules
    from ..sdk.sdkclients import sdkclients
    from . import migrate, modules
    from .client import daily_calls
    from .sdk import twsdkclient

    if TWSDK not in CHANNEL_OPTION:
        CHANNEL_OPTION.append(TWSDK)
    sdkclients[TWSDK] = twsdkclient

    modules.install_overrides()

    orig_do_from = Module.do_from
    daily_set = set(daily_modules.modules)

    async def _do_from_with_interval(self, client):
        token = daily_calls.set(type(self) in daily_set)
        try:
            return await orig_do_from(self, client)
        finally:
            daily_calls.reset(token)

    Module.do_from = _do_from_with_interval

    try:
        migrate.migrate_accounts()
    except Exception:
        logger.exception('TW account migration failed')

    _INSTALLED = True


def _token_stack(acc) -> ContextVar:
    stack = getattr(acc, '_tw_region_tokens', None)
    if stack is None:
        stack = ContextVar(f'tw_region_tokens_{id(acc)}', default=())
        acc._tw_region_tokens = stack
    return stack


async def enter_account(acc) -> None:
    region = REGION_TW if acc.data.channel == TWSDK else REGION_CN
    token = set_region(region)
    stack = _token_stack(acc)
    stack.set(stack.get() + (token,))

    if region == REGION_TW:
        try:
            from .db import ensure_loaded

            await ensure_loaded()
        except Exception:
            logger.exception('台服数据库加载失败')


def exit_account(acc) -> None:
    stack = getattr(acc, '_tw_region_tokens', None)
    if stack is None:
        return
    tokens = stack.get()
    if not tokens:
        return
    token = tokens[-1]
    stack.set(tokens[:-1])
    reset_region(token)


async def on_account_update(account_data, data: dict) -> Optional[str]:
    """Validate/handle TW credentials or transfer-code binding on PUT."""
    from .sdk import classify_input, parse_credentials

    channel = data.get('channel', account_data.channel)
    if channel != TWSDK:
        return None

    username = str(data.get('username', account_data.username) or '')
    password_provided = 'password' in data and data['password'] != '*' * 8
    if not password_provided:
        if 'username' in data or ('channel' in data and account_data.channel != TWSDK):
            try:
                parse_credentials(username, account_data.password)
            except ValueError as ex:
                return str(ex)
        return None

    password = str(data.get('password') or '')
    kind = classify_input(username, password)
    if kind == 'credentials':
        try:
            parse_credentials(username, password)
        except ValueError as ex:
            return str(ex)
        return None
    if kind == 'transfer':
        try:
            from . import transfer

            creds = await transfer.bind(username, password)
            data['username'] = creds.short_udid
            data['password'] = creds.password_field()
            return None
        except Exception as ex:
            return f'台服引继失败：{ex}'
    return '台服请填写 SHORT_UDID + UDID:VIEWER_ID:SERVER_ID，或 引继码(10位) + 引继密码(8-16位)'
