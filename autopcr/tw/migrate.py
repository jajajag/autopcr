import glob
import json
import os
import shutil
import uuid

from ..constants import CONFIG_PATH
from ..util.logger import instance as logger
from .constants import TWSDK


_LEGACY_KEYS = ('viewer_id', 'server_id', 'app_version')


def migrate_accounts(config_path: str = CONFIG_PATH) -> int:
    """Fold legacy TW viewer_id/server_id fields into password and drop them."""
    if not config_path or not os.path.isdir(config_path):
        return 0

    migrated = 0
    for path in glob.glob(os.path.join(config_path, '*', '*.json')):
        try:
            with open(path, 'r', encoding='utf-8') as fp:
                data = json.load(fp)
            if not isinstance(data, dict):
                continue
            if data.get('channel') != TWSDK:
                continue
            if not any(key in data for key in _LEGACY_KEYS):
                continue

            password = str(data.get('password') or '')
            viewer_id = str(data.get('viewer_id') or '').strip()
            server_id = data.get('server_id')
            if ':' not in password and viewer_id:
                suffix = (
                    f'{password}:{viewer_id}:{server_id}'
                    if server_id
                    else f'{password}:{viewer_id}'
                )
                data['password'] = suffix

            for key in _LEGACY_KEYS:
                data.pop(key, None)

            backup_path = f'{path}.bak-tw'
            if not os.path.exists(backup_path):
                shutil.copy2(path, backup_path)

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

            migrated += 1
        except Exception as ex:
            logger.warning('Failed to migrate TW account file %s: %s', path, ex)

    if migrated:
        logger.info('Migrated %d legacy TW account file(s).', migrated)
    return migrated
