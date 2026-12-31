import asyncio
from contextlib import closing
import glob
import json
import os
import re
import sqlite3
import time
from typing import Iterable, Optional
import uuid

import aiohttp
from sqlalchemy import Integer, REAL, Text, create_engine

from ..constants import CACHE_DIR, DATA_DIR
from ..db.dbmgr import TABLE_NAME_KEY, HASHED_NAME, dbmgr
from ..util.logger import instance as logger
from .asset import (
    TW_ROOT_MANIFEST,
    extract_tw_master_database,
    find_tw_master_bundle,
    find_tw_master_manifests,
    normalize_tw_resource_version,
    parse_tw_manifest,
    tw_bundle_url,
    tw_manifest_url,
    validate_tw_resource,
)
from .constants import TW_HEADERS
from . import region as tw_region


TW_VERSION_URL = (
    'https://raw.githubusercontent.com/Expugn/'
    'priconne-database/master/version.json'
)
TW_DATABASE_URL = (
    'https://raw.githubusercontent.com/Expugn/'
    'priconne-database/master/master_tw.db'
)
TW_REQUIRED_TABLES = (
    'campaign_schedule',
    'equipment_data',
    'hatsune_schedule',
    'quest_data',
    'story_detail',
    'unit_data',
)
TW_MAX_MANIFEST_SIZE = 4 * 1024 * 1024
TW_MAX_MASTER_BUNDLE_SIZE = 128 * 1024 * 1024
TW_MAX_MIRROR_DATABASE_SIZE = 128 * 1024 * 1024

_db_lock = asyncio.Lock()
_checked_at: float = 0.0
_highest_resource_version: Optional[str] = None
_last_resource_version: Optional[str] = None
_current: Optional['TwDbMgr'] = None


class TwDbMgr(dbmgr):
    def __init__(self):
        super().__init__()

    def load_db(self, path: str, ver: int) -> None:
        self.dispose()
        self._dbpath = path
        self._engine = create_engine(f'sqlite:///{self._dbpath}')
        self.ver = int(ver)

    def dispose(self) -> None:
        if self._engine is not None:
            self._engine.dispose()
            self._engine = None

    def unhash(
        self,
        rainbow_json: Optional[str] = None,
        *,
        strict: bool = False,
        required_tables: Iterable[str] = (),
    ) -> int:
        rainbow_json = rainbow_json or os.path.join(DATA_DIR, 'rainbow_tw.json')
        if not os.path.exists(rainbow_json):
            message = f'Rainbow table not found: {rainbow_json}'
            if strict:
                raise FileNotFoundError(message)
            logger.error('%s; unhashing skipped.', message)
            return 0

        with open(rainbow_json, 'r', encoding='utf-8') as f:
            rainbow = json.load(f)
        if strict:
            for hashed_table, columns in rainbow.items():
                if not isinstance(columns, dict):
                    raise ValueError(f'Invalid rainbow entry: {hashed_table!r}')
                identifiers = [
                    hashed_table,
                    *(name for name in columns if name != TABLE_NAME_KEY),
                    *columns.values(),
                ]
                if any(
                    not isinstance(name, str)
                    or not re.fullmatch(r'[A-Za-z0-9_]+', name)
                    for name in identifiers
                ):
                    raise ValueError(
                        f'Invalid identifier in rainbow entry {hashed_table!r}'
                    )
        mapping, pattern = self._build_replacer(rainbow)

        def restore(text):
            if not text:
                return text
            return pattern.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)

        logger.info('Start Unhashing TW DB with %s.', rainbow_json)
        with self._engine.connect().execution_options(
            isolation_level='AUTOCOMMIT'
        ) as conn:
            schema_version = conn.exec_driver_sql(
                'PRAGMA schema_version'
            ).scalar()
            rows = conn.exec_driver_sql(
                'SELECT rowid, type, name, tbl_name, sql FROM sqlite_master'
            ).fetchall()

            updates = []
            renamed_tables = 0
            unresolved_tables = 0
            restored_table_names = set()
            for rowid, type_, name, tbl_name, sql in rows:
                restored = (restore(name), restore(tbl_name), restore(sql))
                if type_ == 'table':
                    restored_table_names.add(restored[0])
                    if HASHED_NAME.fullmatch(restored[0]):
                        unresolved_tables += 1
                if restored == (name, tbl_name, sql):
                    continue
                updates.append((*restored, rowid))
                if type_ == 'table' and restored[0] != name:
                    renamed_tables += 1

            minimum_coverage = max(1, len(rainbow) * 4 // 5)
            missing_required = [
                table for table in required_tables
                if table not in restored_table_names
            ]
            if strict and renamed_tables < minimum_coverage:
                raise ValueError(
                    'Rainbow table coverage is too low: '
                    f'decoded {renamed_tables}/{len(rainbow)} tables'
                )
            if missing_required:
                raise ValueError(
                    'Decoded database is missing required tables: '
                    + ', '.join(missing_required)
                )
            if unresolved_tables:
                logger.warning(
                    '%s tables missing from rainbow table, left hashed.',
                    unresolved_tables,
                )

            if not updates:
                logger.info('TW DB is already unhashed, nothing to do.')
                return 0

            try:
                conn.exec_driver_sql('PRAGMA writable_schema=ON')
                conn.exec_driver_sql('BEGIN')
                conn.exec_driver_sql(
                    'UPDATE sqlite_master SET name=?, tbl_name=?, sql=? WHERE rowid=?',
                    updates,
                )
                conn.exec_driver_sql('COMMIT')
                conn.exec_driver_sql(f'PRAGMA schema_version={schema_version + 1}')
                try:
                    conn.exec_driver_sql('PRAGMA writable_schema=RESET')
                except Exception:
                    pass
            finally:
                conn.exec_driver_sql('PRAGMA writable_schema=OFF')

            conn.exec_driver_sql('ANALYZE')

        self._engine.dispose()
        logger.info('TW unhashing complete, %s tables restored.', renamed_tables)
        return renamed_tables


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _sqlite_col_spec(column) -> str:
    if isinstance(column.type, Integer):
        sql_type, default = 'INTEGER', '0'
    elif isinstance(column.type, REAL):
        sql_type, default = 'REAL', '0'
    elif isinstance(column.type, Text):
        sql_type, default = 'TEXT', "''"
    else:
        sql_type, default = 'TEXT', "''"
    if column.nullable:
        return f'{sql_type} DEFAULT {default}'
    return f'{sql_type} NOT NULL DEFAULT {default}'


def conform_schema(path: str) -> None:
    """Align a TW SQLite database with upstream ORM models (idempotent)."""
    from ..db.models import Base

    engine = create_engine(f'sqlite:///{path}')
    try:
        with closing(sqlite3.connect(path)) as conn:
            for table in Base.metadata.sorted_tables:
                info = conn.execute(
                    f'PRAGMA table_info({_quote_ident(table.name)})'
                ).fetchall()
                if not info:
                    table.create(bind=engine, checkfirst=True)
                    continue

                existing_cols = {row[1] for row in info}
                pk_cols = {col.name for col in table.columns if col.primary_key}
                if not pk_cols.issubset(existing_cols):
                    missing_pk = sorted(pk_cols - existing_cols)
                    logger.warning(
                        'TW DB table %s missing primary key column(s) %s; '
                        'recreating empty table',
                        table.name,
                        missing_pk,
                    )
                    conn.execute(f'DROP TABLE {_quote_ident(table.name)}')
                    conn.commit()
                    table.create(bind=engine, checkfirst=True)
                    continue

                for col in table.columns:
                    if col.name not in existing_cols:
                        spec = _sqlite_col_spec(col)
                        conn.execute(
                            f'ALTER TABLE {_quote_ident(table.name)} '
                            f'ADD COLUMN {_quote_ident(col.name)} {spec}'
                        )
            conn.commit()
    finally:
        engine.dispose()


def _tw_db_dir() -> str:
    return os.path.join(CACHE_DIR, 'db', tw_region.REGION_TW)


def _cached_databases():
    return glob.glob(os.path.join(_tw_db_dir(), '**', '*.db'), recursive=True)


def _tw_database_path(
    source: str,
    version: int,
    identity: Optional[str] = None,
) -> str:
    if source not in {'official', 'mirror'}:
        raise ValueError(f'Unsupported TW database source: {source}')
    suffix = ''
    if identity:
        identity = str(identity).strip().lower()
        if source != 'mirror':
            raise ValueError('Only TW mirror caches accept an identity')
        if (
            not 8 <= len(identity) <= 128
            or any(ch not in '0123456789abcdef' for ch in identity)
        ):
            raise ValueError('Invalid TW mirror cache identity')
        suffix = f'-{identity}'
    return os.path.join(
        _tw_db_dir(), source, f'{int(version):08d}{suffix}.db'
    )


def _legacy_tw_database_path(version: int) -> str:
    return os.path.join(_tw_db_dir(), f'{int(version):08d}.db')


def _version_from_path(path: str) -> int:
    stem = os.path.splitext(os.path.basename(path))[0]
    return int(stem.split('-', 1)[0])


def _valid_tw_cache(path: str) -> bool:
    try:
        uri = f"file:{os.path.abspath(path).replace(os.sep, '/')}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as connection:
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            return all(table in tables for table in TW_REQUIRED_TABLES)
    except (OSError, sqlite3.DatabaseError):
        return False


def _quick_check(path: str) -> bool:
    try:
        uri = f"file:{os.path.abspath(path).replace(os.sep, '/')}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as connection:
            return connection.execute('PRAGMA quick_check').fetchone() == ('ok',)
    except (OSError, sqlite3.DatabaseError):
        return False


def _valid_tw_database_file(path: Optional[str]) -> bool:
    return (
        bool(path)
        and os.path.exists(path)
        and _valid_tw_cache(path)
        and _quick_check(path)
    )


def _first_valid_tw_database(paths) -> Optional[str]:
    return next(
        (path for path in paths if _valid_tw_database_file(path)),
        None,
    )


def _valid_tw_cached_databases():
    return [
        path
        for path in _cached_databases()
        if _valid_tw_database_file(path)
    ]


def _is_tw_source_path(path: Optional[str], source: str) -> bool:
    if not path:
        return False
    source_dir = os.path.normcase(os.path.abspath(os.path.join(
        _tw_db_dir(), source
    )))
    return os.path.normcase(os.path.dirname(os.path.abspath(path))) == source_dir


async def _get_bytes(
    url: str,
    *,
    trust_env: bool = True,
    max_size: Optional[int] = None,
) -> bytes:
    timeout = aiohttp.ClientTimeout(total=300)
    async with aiohttp.ClientSession(
        timeout=timeout,
        trust_env=trust_env,
    ) as session:
        async with session.get(url) as response:
            response.raise_for_status()
            if (
                max_size is not None
                and response.content_length is not None
                and response.content_length > max_size
            ):
                raise ValueError(
                    f'Resource exceeds the {max_size}-byte download limit'
                )
            payload = bytearray()
            async for chunk in response.content.iter_chunked(256 * 1024):
                payload.extend(chunk)
                if max_size is not None and len(payload) > max_size:
                    raise ValueError(
                        f'Resource exceeds the {max_size}-byte download limit'
                    )
            return bytes(payload)


async def _get_json(url: str) -> dict:
    timeout = aiohttp.ClientTimeout(total=30)
    async with aiohttp.ClientSession(timeout=timeout, trust_env=True) as session:
        async with session.get(url) as response:
            response.raise_for_status()
            return await response.json(content_type=None)


def _tw_region_info(info: dict) -> dict:
    regional = info.get('TW') or info.get('tw') or info
    if not isinstance(regional, dict):
        raise ValueError('台服数据库版本信息格式无效')
    return regional


def _tw_version(info: dict) -> int:
    regional = _tw_region_info(info)
    if 'version' not in regional:
        raise ValueError('无法从台服数据库版本信息中读取 TW.version')
    return int(str(regional['version']))


def _tw_mirror_hash(info: dict) -> str:
    return str(_tw_region_info(info).get('hash', '')).strip().lower()


def _tw_mirror_hash_path(database_path: str) -> str:
    return database_path + '.hash'


def _tw_mirror_cache_matches(path: str, expected_hash: str) -> bool:
    if not _valid_tw_database_file(path):
        return False
    if not expected_hash:
        return True
    try:
        with open(_tw_mirror_hash_path(path), 'r', encoding='ascii') as fp:
            return fp.read().strip().lower() == expected_hash
    except OSError:
        return False


def _first_matching_tw_mirror(paths, expected_hash: str) -> Optional[str]:
    return next(
        (
            path for path in paths
            if _tw_mirror_cache_matches(path, expected_hash)
        ),
        None,
    )


def _write_tw_mirror_hash(database_path: str, value: str) -> None:
    path = _tw_mirror_hash_path(database_path)
    temp_path = f'{path}.{os.getpid()}.{uuid.uuid4().hex}.tmp'
    try:
        with open(temp_path, 'w', encoding='ascii') as fp:
            fp.write(value.strip().lower() + '\n')
        os.replace(temp_path, path)
    finally:
        try:
            os.remove(temp_path)
        except FileNotFoundError:
            pass


def _prune_tw_mirror_variants(
    version: int,
    current_path: str,
    keep: int = 2,
) -> None:
    if keep < 1 or not _is_tw_source_path(current_path, 'mirror'):
        return
    directory = os.path.dirname(os.path.abspath(current_path))
    pattern = os.path.join(directory, f'{int(version):08d}-*.db')
    candidates = [
        os.path.abspath(path)
        for path in glob.glob(pattern)
        if os.path.isfile(path)
    ]
    current = os.path.abspath(current_path)
    if current not in candidates:
        return

    others = [path for path in candidates if path != current]
    others.sort(key=os.path.getmtime, reverse=True)
    retained = {current, *others[:keep - 1]}
    for path in candidates:
        if path in retained:
            continue
        for stale_path in (path, _tw_mirror_hash_path(path)):
            try:
                os.remove(stale_path)
            except FileNotFoundError:
                pass
            except OSError as ex:
                logger.warning(
                    'Unable to remove stale TW mirror cache %s: %s',
                    stale_path,
                    ex,
                )


def _build_tw_database(
    raw: bytes,
    save_path: str,
    version: int,
    decode_hashed_names: bool = True,
) -> None:
    if not raw.startswith(b'SQLite format 3\x00'):
        raise ValueError('台服数据库格式无效')

    rainbow_path = os.getenv(
        'AUTOPCR_TW_RAINBOW_PATH',
        os.path.join(DATA_DIR, 'rainbow_tw.json'),
    )
    temp_path = f'{save_path}.{os.getpid()}.{uuid.uuid4().hex}.tmp'
    builder = TwDbMgr()
    try:
        with open(temp_path, 'wb') as fp:
            fp.write(raw)
        if decode_hashed_names:
            builder.load_db(temp_path, version)
            builder.unhash(
                rainbow_path,
                strict=True,
                required_tables=TW_REQUIRED_TABLES,
            )
            builder.dispose()
        conform_schema(temp_path)
        if not _valid_tw_cache(temp_path) or not _quick_check(temp_path):
            raise ValueError('解码后的台服数据库完整性检查失败')
        os.replace(temp_path, save_path)
    finally:
        builder.dispose()
        try:
            os.remove(temp_path)
        except FileNotFoundError:
            pass


def _env_flag(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {'1', 'true', 'yes', 'on'}


def _tw_official_version(resource_version: object = None) -> str:
    return normalize_tw_resource_version(
        resource_version or TW_HEADERS['RES-VER']
    )


def _effective_resource_version(resource_version: object = None) -> str:
    candidates = []
    if resource_version is not None:
        try:
            candidates.append(_tw_official_version(resource_version))
        except ValueError:
            pass
    if _highest_resource_version is not None:
        candidates.append(_highest_resource_version)
    if not candidates:
        return _tw_official_version(None)
    return max(candidates, key=int)


def _tw_bundle_cache_path(resource_version: str, xxhash64: str) -> str:
    return os.path.join(
        _tw_db_dir(),
        'resources',
        f'{resource_version}-{xxhash64}.unity3d',
    )


def _read_valid_tw_resource(path: str, entry) -> bytes:
    try:
        if os.path.getsize(path) > TW_MAX_MASTER_BUNDLE_SIZE:
            raise ValueError('cached TW master bundle exceeds safety limit')
        with open(path, 'rb') as fp:
            payload = fp.read()
        validate_tw_resource(payload, entry)
        return payload
    except (OSError, ValueError):
        return b''


def _cache_tw_resource(path: str, payload: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp_path = f'{path}.{os.getpid()}.{uuid.uuid4().hex}.tmp'
    try:
        with open(temp_path, 'wb') as fp:
            fp.write(payload)
        os.replace(temp_path, path)
    finally:
        try:
            os.remove(temp_path)
        except FileNotFoundError:
            pass


async def _download_tw_official_master_bundle(resource_version: str):
    base_url = os.getenv(
        'AUTOPCR_TW_RESOURCE_BASE_URL',
        'https://img-pc.so-net.tw',
    ).strip().rstrip('/')
    trust_env = _env_flag('AUTOPCR_TW_USE_SYSTEM_PROXY', False)
    root_payload = await _get_bytes(
        tw_manifest_url(resource_version, TW_ROOT_MANIFEST, base_url),
        trust_env=trust_env,
        max_size=TW_MAX_MANIFEST_SIZE,
    )
    master_manifests = find_tw_master_manifests(
        parse_tw_manifest(root_payload)
    )
    if not master_manifests:
        raise ValueError('TW root manifest contains no master-data manifest')

    last_error = None
    master_entry = None
    for manifest_entry in master_manifests:
        if manifest_entry.size > TW_MAX_MANIFEST_SIZE:
            last_error = ValueError(
                f'TW manifest exceeds safety limit: {manifest_entry.name}'
            )
            continue
        try:
            manifest_payload = await _get_bytes(
                tw_manifest_url(
                    resource_version, manifest_entry.name, base_url
                ),
                trust_env=trust_env,
                max_size=manifest_entry.size,
            )
            validate_tw_resource(manifest_payload, manifest_entry)
            master_entry = find_tw_master_bundle(
                parse_tw_manifest(manifest_payload)
            )
            break
        except Exception as ex:
            last_error = ex
    if master_entry is None:
        raise ValueError(
            'Unable to resolve the TW master-data AssetBundle'
        ) from last_error
    if master_entry.size > TW_MAX_MASTER_BUNDLE_SIZE:
        raise ValueError('TW master-data AssetBundle exceeds safety limit')

    cache_path = _tw_bundle_cache_path(
        resource_version, master_entry.xxhash64
    )
    loop = asyncio.get_running_loop()
    bundle = await loop.run_in_executor(
        None, _read_valid_tw_resource, cache_path, master_entry
    )
    if not bundle:
        bundle = await _get_bytes(
            tw_bundle_url(master_entry.xxhash64, base_url),
            trust_env=trust_env,
            max_size=master_entry.size,
        )
        validate_tw_resource(bundle, master_entry)
        await loop.run_in_executor(
            None, _cache_tw_resource, cache_path, bundle
        )
    return cache_path, master_entry


async def _update_tw_official_database(
    resource_version: object = None,
) -> int:
    resource_version = _tw_official_version(resource_version)
    version = int(resource_version)
    save_path = _tw_database_path('official', version)
    os.makedirs(os.path.dirname(save_path), exist_ok=True)
    loop = asyncio.get_running_loop()
    if await loop.run_in_executor(
        None, _valid_tw_database_file, save_path
    ):
        return version

    bundle_path, _ = await _download_tw_official_master_bundle(
        resource_version
    )
    raw = await loop.run_in_executor(
        None, extract_tw_master_database, bundle_path
    )
    await loop.run_in_executor(
        None, _build_tw_database, raw, save_path, version
    )
    return version


async def _update_tw_mirror_database():
    version_url = os.getenv(
        'AUTOPCR_TW_DB_VERSION_URL', TW_VERSION_URL
    ).strip()
    database_url = os.getenv(
        'AUTOPCR_TW_DB_URL', TW_DATABASE_URL
    ).strip()
    version_info = await _get_json(version_url)
    version = _tw_version(version_info)
    expected_hash = _tw_mirror_hash(version_info)
    save_path = _tw_database_path(
        'mirror', version, expected_hash or None
    )
    os.makedirs(os.path.dirname(save_path), exist_ok=True)
    loop = asyncio.get_running_loop()
    cached_path = await loop.run_in_executor(
        None,
        _first_matching_tw_mirror,
        (
            save_path,
            _tw_database_path('mirror', version),
            _legacy_tw_database_path(version),
        ),
        expected_hash,
    )
    if cached_path:
        return version, cached_path

    raw = await _get_bytes(
        database_url,
        max_size=TW_MAX_MIRROR_DATABASE_SIZE,
    )
    confirmed_info = await _get_json(version_url)
    confirmed_hash = _tw_mirror_hash(confirmed_info)
    if (
        _tw_version(confirmed_info) != version
        or confirmed_hash != expected_hash
    ):
        raise RuntimeError('台服数据库在下载过程中发生版本切换，请重试')
    await loop.run_in_executor(
        None, _build_tw_database, raw, save_path, version, False
    )
    if confirmed_hash:
        await loop.run_in_executor(
            None, _write_tw_mirror_hash, save_path, confirmed_hash
        )
    return version, save_path


async def _update_tw_database(
    resource_version: object = None,
    allow_mirror: bool = True,
):
    if _env_flag('AUTOPCR_TW_OFFICIAL_DB', True):
        try:
            version = await _update_tw_official_database(resource_version)
            return version, _tw_database_path('official', version)
        except Exception as ex:
            if not allow_mirror:
                logger.warning(
                    'TW official master-data update failed; retaining the '
                    'current verified official cache: %s',
                    ex,
                )
                raise
            logger.warning(
                'TW official master-data update failed; using mirror fallback: %s',
                ex,
            )
    return await _update_tw_mirror_database()


def _activate_db(path: str, version: int) -> None:
    global _current
    from ..db.database import database

    conform_schema(path)
    mgr = TwDbMgr()
    mgr.load_db(path, version)
    new_db = database()
    new_db.update(mgr)
    _current = mgr
    if tw_region.router is not None:
        tw_region.router.set_tw(new_db)


async def ensure_loaded(resource_version: object = None) -> int:
    global _checked_at, _highest_resource_version, _last_resource_version

    if (
        resource_version is None
        and _current is not None
        and _current.ver is not None
    ):
        return _current.ver

    requested_resource_version = _effective_resource_version(resource_version)
    _highest_resource_version = requested_resource_version
    requested_cache = _tw_database_path(
        'official', int(requested_resource_version)
    )
    check_interval = max(
        60,
        int(os.getenv('AUTOPCR_TW_DB_CHECK_INTERVAL', '3600')),
    )
    active_check_interval = check_interval
    if (
        _env_flag('AUTOPCR_TW_OFFICIAL_DB', True)
        and (_current is None or _current._dbpath != requested_cache)
    ):
        active_check_interval = min(check_interval, 300)

    if (
        _current is not None
        and _current.ver is not None
        and _last_resource_version == requested_resource_version
        and time.monotonic() - _checked_at < active_check_interval
    ):
        return _current.ver

    async with _db_lock:
        if (
            _current is not None
            and _current.ver is not None
            and _last_resource_version == requested_resource_version
            and time.monotonic() - _checked_at < active_check_interval
        ):
            return _current.ver

        os.makedirs(_tw_db_dir(), exist_ok=True)
        loop = asyncio.get_running_loop()
        cached = await loop.run_in_executor(None, _valid_tw_cached_databases)
        try:
            keep_current_official = (
                _env_flag('AUTOPCR_TW_OFFICIAL_DB', True)
                and _current is not None
                and _current._dbpath in cached
                and _is_tw_source_path(_current._dbpath, 'official')
            )
            version, preferred_path = await _update_tw_database(
                requested_resource_version,
                allow_mirror=not keep_current_official,
            )
            candidates = [preferred_path]
            if version == int(requested_resource_version):
                candidates.append(_tw_database_path('official', version))
            candidates.extend((
                _tw_database_path('mirror', version),
                _legacy_tw_database_path(version),
            ))
            path = await loop.run_in_executor(
                None, _first_valid_tw_database, candidates
            )
            if path is None:
                raise ValueError('新下载的台服数据库缓存校验失败')
        except Exception as ex:
            logger.warning(
                '台服数据库更新失败，尝试使用已验证的本地缓存：%s', ex
            )
            if requested_cache in cached:
                path = requested_cache
                version = int(requested_resource_version)
            elif (
                _current is not None
                and _current.ver is not None
                and _current._dbpath in cached
            ):
                path = _current._dbpath
                version = _current.ver
            elif cached:
                path = max(cached, key=os.path.getmtime)
                version = _version_from_path(path)
            else:
                raise

        if (
            _current is None
            or _current.ver != version
            or _current._dbpath != path
        ):
            await loop.run_in_executor(None, _activate_db, path, version)
        if _is_tw_source_path(path, 'mirror'):
            await loop.run_in_executor(
                None, _prune_tw_mirror_variants, version, path
            )
        _checked_at = time.monotonic()
        _last_resource_version = requested_resource_version
        return version


def schedule_warmup() -> None:
    async def _run():
        try:
            await ensure_loaded()
        except Exception:
            logger.exception('TW database warmup failed')

    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = asyncio.get_event_loop()
    loop.create_task(_run())
