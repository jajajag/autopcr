from typing import Dict, Optional, Tuple

from ..db.database import db
from ..db.models import BattlepassSeason
from ..model.common import UserBattlepassInfo, UserBattlepassLineInfo
from ..model.enums import eMissionStatusType
from ..model.error import SkipError
from ..model.requests import (
    BattlepassReceiveLevelRewardRequest,
    BattlepassReceiveMissionRewardRequest,
    BattlepassTopRequest,
)
from .client import TwPoolClientWrapper, dungeon_type


_OVERRIDDEN = False


def tw_override(target):
    """Wrap ``target.do_task`` so TW clients run the registered handler."""

    def decorator(fn):
        orig = target.do_task

        async def do_task(self, client):
            if isinstance(client, TwPoolClientWrapper):
                return await fn(self, client, orig)
            return await orig(self, client)

        target.do_task = do_task
        return fn

    return decorator


def unsupported(*classes) -> None:
    for target in classes:
        async def _skip(self, client, orig):
            raise SkipError('台服暂不支持此功能')

        tw_override(target)(_skip)


def _battlepass_season_map() -> Dict[int, BattlepassSeason]:
    with db.dbmgr.session() as session:
        return BattlepassSeason.query(session).to_dict(
            lambda x: x.season_id, lambda x: x
        )


def _tw_safe_target_level(
    info: UserBattlepassInfo,
    line_by_id: Dict[int, UserBattlepassLineInfo],
    current_level: int,
) -> Tuple[int, bool]:
    received_lines = info.line_received_level_list or []
    if not received_lines:
        return 0, True

    next_stamina_levels = []
    for received in received_lines:
        line = line_by_id.get(received.line_id)
        if line is None or line.level_list is None:
            return 0, True
        for reward in line.level_list:
            if reward.level is None or reward.type is None:
                return 0, True
            if (
                received.level < reward.level <= current_level
                and db.is_stamina_type(reward.type)
            ):
                next_stamina_levels.append(reward.level)

    if next_stamina_levels:
        target = min(current_level, min(next_stamina_levels) - 1)
        if target < max(line.level for line in received_lines):
            target = min(line.level for line in received_lines)
        return target, False
    return current_level, False


def _tw_current_level(
    info: UserBattlepassInfo, seasons: Dict[int, BattlepassSeason]
) -> Optional[int]:
    season = seasons.get(info.season_id)
    if (
        season is None
        or info.point is None
        or season.next_level_point <= 0
    ):
        return None
    return info.point // season.next_level_point + 1


async def _battlepass_top(client: TwPoolClientWrapper):
    return await client.request(BattlepassTopRequest())


async def _battlepass_receive_mission_reward(
    client: TwPoolClientWrapper, season_id: int, mission_id_list
):
    req = BattlepassReceiveMissionRewardRequest()
    req.season_id = season_id
    req.mission_id_list = mission_id_list
    resp = await client.request(req)
    for reward in resp.reward_list or []:
        client.data.update_inventory(reward)
    return resp


async def _battlepass_receive_level_reward(
    client: TwPoolClientWrapper, season_id: int, target_level: int
):
    req = BattlepassReceiveLevelRewardRequest()
    req.season_id = season_id
    req.target_level = target_level
    resp = await client.request(req)
    for reward in resp.reward_list or []:
        client.data.update_inventory(reward)
    if resp.user_jewel:
        client.data.jewel = resp.user_jewel
    if resp.user_gold:
        client.data.gold = resp.user_gold
    if resp.stamina_info:
        client.data.stamina = resp.stamina_info.user_stamina
        client.data.stamina_full_recovery_time = (
            resp.stamina_info.stamina_full_recovery_time
        )
    info = client.tw_battlepass_info.get(season_id)
    if info:
        for line in info.line_received_level_list or []:
            line.level = target_level
    return resp


async def _seasonpass_accept_tw(self, client: TwPoolClientWrapper, orig):
    await client.refresh()
    rewards = []
    received_any = False
    for info in client.tw_battlepass_info.values():
        mission_ids = [
            mission.mission_id
            for mission in info.mission_progress_list or []
            if mission.status == eMissionStatusType.EnableReceive
        ]
        if mission_ids:
            received_any = True
            resp = await _battlepass_receive_mission_reward(
                client, info.season_id, mission_ids
            )
            rewards.extend(resp.reward_list or [])
    if not received_any:
        raise SkipError('没有可领取的赛季通行证任务奖励')
    if rewards:
        reward = await client.serialize_reward_summary(rewards)
        self._log(f'领取了赛季通行证任务奖励，获得了{reward}')
    else:
        self._log('领取了赛季通行证任务奖励')


async def _seasonpass_reward_tw(self, client: TwPoolClientWrapper, orig):
    await client.refresh()
    battlepasses = list(client.tw_battlepass_info.values())
    if not battlepasses:
        raise SkipError('目前无进行中的赛季通行证')

    seasons = _battlepass_season_map()
    exclude_stamina = self.get_config('seasonpass_reward_stamina_exclude')
    line_by_id = {}
    if exclude_stamina:
        top = await _battlepass_top(client)
        line_by_id = {line.line_id: line for line in top.line_list or []}

    rewards = []
    claimed_any = False
    blocked_by_stamina = False
    incomplete_line_data = False
    incomplete_master_data = False
    for info in battlepasses:
        received_lines = info.line_received_level_list or []
        if not received_lines:
            incomplete_line_data = True
            continue

        current_level = _tw_current_level(info, seasons)
        if current_level is None:
            incomplete_master_data = True
            continue

        target_level = current_level
        if exclude_stamina:
            target_level, incomplete = _tw_safe_target_level(
                info, line_by_id, current_level
            )
            if incomplete:
                incomplete_line_data = True
                continue
            blocked_by_stamina |= (
                target_level < current_level
                and any(line.level < current_level for line in received_lines)
            )

        if any(line.level < target_level for line in received_lines):
            claimed_any = True
            resp = await _battlepass_receive_level_reward(
                client, info.season_id, target_level
            )
            rewards.extend(resp.reward_list or [])

    if incomplete_line_data:
        self._warn('通行证奖励线数据不完整，已跳过以避免误领体力')
    if incomplete_master_data:
        self._warn('通行证等级主数据不完整，已跳过奖励领取')
    if blocked_by_stamina:
        self._warn('下一个未领取区间包含体力，已停在该等级之前')
    if claimed_any:
        if rewards:
            reward = await client.serialize_reward_summary(rewards)
            self._log(f'领取了赛季通行证奖励，获得了:\n{reward}')
        else:
            self._log('领取了赛季通行证奖励')
        return
    if self.is_warn:
        return
    raise SkipError('没有可领取的赛季通行证奖励')


def install_overrides() -> None:
    """Register TW module overrides (idempotent)."""
    global _OVERRIDDEN
    if _OVERRIDDEN:
        return

    from ..module.modules.daily import seasonpass_accept, seasonpass_reward
    from ..module.modules.gacha import monthly_gacha
    from ..module.modules.shop import travel_shop
    from ..module.modules.sweep import special_underground_skip

    unsupported(monthly_gacha, travel_shop)

    @tw_override(special_underground_skip)
    async def _special_dungeon_tw(self, client, orig):
        token = dungeon_type.set(2)
        try:
            return await orig(self, client)
        finally:
            dungeon_type.reset(token)

    tw_override(seasonpass_accept)(_seasonpass_accept_tw)
    tw_override(seasonpass_reward)(_seasonpass_reward_tw)
    _OVERRIDDEN = True
