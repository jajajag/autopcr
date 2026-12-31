import os
import sys


_REQUIRED_OVERRIDES = (
    ('autopcr.module.modules.daily', 'seasonpass_accept'),
    ('autopcr.module.modules.daily', 'seasonpass_reward'),
    ('autopcr.module.modules.gacha', 'monthly_gacha'),
    ('autopcr.module.modules.room', 'room_like_back'),
    ('autopcr.module.modules.shop', 'travel_shop'),
    ('autopcr.module.modules.sweep', 'special_underground_skip'),
)

_REQUIRED_HOOK_FILES = (
    'autopcr/core/clientpool.py',
    'autopcr/db/database.py',
    'autopcr/module/accountmgr.py',
    'autopcr/http_server/httpserver.py',
    'autopcr/model/__init__.py',
)


def main() -> int:
    errors = []

    import importlib

    for mod_name, cls_name in _REQUIRED_OVERRIDES:
        try:
            mod = importlib.import_module(mod_name)
            cls = getattr(mod, cls_name)
            if not callable(getattr(cls, 'do_task', None)):
                errors.append(f'{mod_name}.{cls_name} missing callable do_task')
        except Exception as ex:
            errors.append(f'Failed to inspect {mod_name}.{cls_name}: {ex}')

    try:
        from ..core.clientpool import PoolClientWrapper  # noqa: F401
        from ..core.sessionmgr import sessionmgr  # noqa: F401
    except Exception as ex:
        errors.append(f'Core client/session import failed: {ex}')

    try:
        from ..db.models import BattlepassSeason
        from ..model.requests import (  # noqa: F401
            BattlepassReceiveLevelRewardRequest,
            BattlepassReceiveMissionRewardRequest,
            BattlepassTopRequest,
        )
        from ..model.responses import HomeIndexResponse

        fields = getattr(HomeIndexResponse, 'model_fields', None)
        if fields is None:
            fields = getattr(HomeIndexResponse, '__fields__', {})
        if 'battlepass_info_list' not in fields:
            errors.append('HomeIndexResponse missing battlepass_info_list')
        if not hasattr(BattlepassSeason, 'next_level_point'):
            errors.append('BattlepassSeason missing next_level_point')
    except Exception as ex:
        errors.append(f'Model/DB schema check failed: {ex}')

    root_dir = os.path.abspath(
        os.path.join(os.path.dirname(__file__), '..', '..')
    )
    for rel_path in _REQUIRED_HOOK_FILES:
        full_path = os.path.join(root_dir, rel_path)
        try:
            with open(full_path, 'r', encoding='utf-8') as fp:
                if '[tw]' not in fp.read():
                    errors.append(f'{rel_path} missing [tw] hook marker')
        except OSError as ex:
            errors.append(f'Cannot read {rel_path}: {ex}')

    if errors:
        for err in errors:
            print(f'ERROR: {err}', file=sys.stderr)
        return 1

    print('OK')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
