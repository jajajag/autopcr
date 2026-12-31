import asyncio
from contextlib import closing
import json
import os
import re
import sqlite3
import tempfile
import unittest
from base64 import b64decode, b64encode
from hashlib import sha1
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from msgpack import packb

from autopcr.tw import crypto, db as tw_db, modules as tw_modules, region as tw_region
from autopcr.tw.client import TwPoolClientWrapper, dungeon_type, normalize_response
from autopcr.tw.compat import patch_enums
from autopcr.tw.migrate import migrate_accounts
from autopcr.tw.sdk import classify_input, parse_credentials, twsdkclient


class TwCoreTests(unittest.TestCase):
    def test_crypto_roundtrip(self):
        udid = '00112233-4455-6677-8899-aabbccddeeff'
        iv = crypto.iv_for(udid)
        key = crypto.create_key()
        self.assertEqual(len(key), 32)
        self.assertEqual(len(iv), 16)

        payload = {'hello': 'world', 'num': 42, 'nested': [1, 2, 3]}
        body, packed = crypto.pack_body(payload, key, iv)
        self.assertEqual(body[-32:], key)

        raw_b64 = b64encode(body)
        decoded, out_key = crypto.decrypt_response(raw_b64, iv)
        self.assertEqual(out_key, key)
        self.assertEqual(decoded, payload)
        self.assertEqual(packed, packb(payload, use_bin_type=False))

    def test_encode_identifier_format_and_digits(self):
        sample = '12345'
        encoded = crypto.encode_identifier(sample)
        self.assertTrue(encoded.startswith('0005'))
        self.assertEqual(len(encoded), 4 + len(sample) * 4 + 32)

        body = encoded[4:-32]
        tail = encoded[-32:]
        self.assertTrue(re.fullmatch(r'[1-8]{32}', tail))
        for i, ch in enumerate(sample):
            chunk = body[i * 4:(i + 1) * 4]
            self.assertIn(chunk[0], '12345678')
            self.assertIn(chunk[1], '12345678')
            self.assertEqual(chunk[2], chr(ord(ch) + 10))
            self.assertIn(chunk[3], '12345678')

    def test_make_param_zero_viewer_id(self):
        udid = '00112233-4455-6677-8899-aabbccddeeff'
        packed = b'abc'
        expected_zero = sha1(
            (udid + '/tool/signup' + b64encode(packed).decode('ascii')).encode('utf-8')
        ).hexdigest()
        self.assertEqual(
            crypto.make_param(udid, 'tool/signup', packed, 0), expected_zero
        )
        self.assertEqual(
            crypto.make_param(udid, '/tool/signup', packed, '0'), expected_zero
        )
        expected_nonzero = sha1(
            (udid + '/home/index' + b64encode(packed).decode('ascii') + '1234567890').encode('utf-8')
        ).hexdigest()
        self.assertEqual(
            crypto.make_param(udid, 'home/index', packed, 1234567890),
            expected_nonzero,
        )

    def test_parse_credentials_and_classify(self):
        creds = parse_credentials(
            '123456789', '00112233445566778899aabbccddeeff:1234567890:2'
        )
        self.assertEqual(creds.short_udid, '123456789')
        self.assertEqual(creds.udid, '00112233-4455-6677-8899-aabbccddeeff')
        self.assertEqual(creds.viewer_id, '1234567890')
        self.assertEqual(creds.server_id, 2)
        self.assertEqual(
            creds.password_field(),
            '00112233-4455-6677-8899-aabbccddeeff:1234567890:2',
        )

        # Inferred server_id from first digit of viewer_id
        inferred = parse_credentials(
            '12345', '00112233-4455-6677-8899-aabbccddeeff:3123456789'
        )
        self.assertEqual(inferred.server_id, 3)

        with self.assertRaises(ValueError):
            parse_credentials('abc', '00112233-4455-6677-8899-aabbccddeeff:1234567890:1')
        with self.assertRaises(ValueError):
            parse_credentials('12345', 'not-a-uuid:1234567890:1')
        with self.assertRaises(ValueError):
            parse_credentials('12345', '00112233-4455-6677-8899-aabbccddeeff:1234567890:9')

        self.assertEqual(
            classify_input('123', '00112233-4455-6677-8899-aabbccddeeff:1234567890:1'),
            'credentials',
        )
        self.assertEqual(classify_input('1234567890', 'Abcd1234'), 'transfer')
        self.assertEqual(classify_input('12345', 'short'), 'invalid')

    def test_twsdkclient_invalid_credentials_does_not_raise(self):
        from autopcr.core.sdkclient import account, platform

        bad = account('bad_short_udid', 'not-a-uuid:12345:1', platform.Android)
        sdk = twsdkclient(bad)
        self.assertTrue(sdk.error)
        self.assertIsInstance(sdk.header(), dict)

        transfer_acc = account('1234567890', 'Pass1234', platform.Android)
        transfer_sdk = twsdkclient(transfer_acc)
        self.assertTrue(transfer_sdk.error)
        self.assertIn('引继', transfer_sdk.error)

    def test_enum_compat_scoped_to_tw(self):
        from autopcr.model.enums import ePartyType

        patch_enums()
        token = tw_region.set_region(tw_region.REGION_TW)
        try:
            member = ePartyType(9999)
            self.assertEqual(int(member), 9999)
        finally:
            tw_region.reset_region(token)

        self.assertNotIn(9999, ePartyType._value2member_map_)
        with self.assertRaises(ValueError):
            ePartyType(9999)

    def test_database_router_region_switching(self):
        cn_obj = SimpleNamespace(tag='cn', greet=lambda: 'hi-cn')
        tw_obj = SimpleNamespace(tag='tw', greet=lambda: 'hi-tw')
        router = tw_region.DatabaseRouter(cn_obj)
        self.assertEqual(router.tag, 'cn')
        self.assertEqual(router.greet(), 'hi-cn')

        token = tw_region.set_region(tw_region.REGION_TW)
        try:
            with self.assertRaises(ValueError):
                _ = router.tag
            router.set_tw(tw_obj)
            self.assertEqual(router.tag, 'tw')
            self.assertEqual(router.greet(), 'hi-tw')
        finally:
            tw_region.reset_region(token)

        self.assertEqual(router.tag, 'cn')

    def test_conform_schema_idempotent(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, 'tw_test.db')
            with closing(sqlite3.connect(db_path)) as conn:
                conn.execute(
                    'CREATE TABLE battlepass_season (season_id INTEGER PRIMARY KEY)'
                )
                conn.commit()

            tw_db.conform_schema(db_path)
            tw_db.conform_schema(db_path)

            with closing(sqlite3.connect(db_path)) as conn:
                cols = {
                    row[1]
                    for row in conn.execute('PRAGMA table_info("battlepass_season")')
                }
                tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
            self.assertIn('next_level_point', cols)
            self.assertIn('unit_data', tables)

    def test_normalize_response_dungeon_types(self):
        req = SimpleNamespace(url='home/index')
        make_payload = lambda: {
            'data': {
                'dungeon_info': {
                    'enter_area_info_list': [
                        {'dungeon_type': 1, 'dungeon_area_id': 31001},
                        {'dungeon_type': 2, 'dungeon_area_id': 41002},
                    ],
                    'rest_challenge_count': [
                        {'dungeon_type': 1, 'count': 0},
                        {'dungeon_type': 2, 'count': 3},
                    ],
                },
                'talent_quest_area_info': None,
            }
        }

        t1 = dungeon_type.set(1)
        try:
            out1 = normalize_response(req, make_payload())
        finally:
            dungeon_type.reset(t1)
        self.assertEqual(out1['data']['dungeon_info']['enter_area_id'], 31001)
        self.assertEqual(out1['data']['dungeon_info']['rest_challenge_count'][0]['count'], 0)
        self.assertEqual(out1['data']['talent_quest_area_info'], [])
        self.assertEqual(out1['data']['cleared_talent_quest_id_list'], [])

        t2 = dungeon_type.set(2)
        try:
            out2 = normalize_response(req, make_payload())
        finally:
            dungeon_type.reset(t2)
        self.assertEqual(out2['data']['dungeon_info']['enter_area_id'], 41002)
        self.assertEqual(out2['data']['dungeon_info']['rest_challenge_count'][0]['count'], 3)

    def test_tw_override_dispatch(self):
        class DummyModule:
            async def do_task(self, client):
                return 'cn'

        @tw_modules.tw_override(DummyModule)
        async def _tw_impl(self, client, orig):
            return 'tw'

        mod = DummyModule()
        fake_tw = TwPoolClientWrapper.__new__(TwPoolClientWrapper)
        fake_cn = object()

        self.assertEqual(asyncio.run(mod.do_task(fake_tw)), 'tw')
        self.assertEqual(asyncio.run(mod.do_task(fake_cn)), 'cn')

    def test_migrate_accounts(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            user_dir = os.path.join(tmpdir, '12345')
            os.makedirs(user_dir)
            tw_file = os.path.join(user_dir, 'tw1.json')
            with open(tw_file, 'w', encoding='utf-8') as fp:
                json.dump(
                    {
                        'username': '99999',
                        'password': '00112233-4455-6677-8899-aabbccddeeff',
                        'channel': '台服',
                        'viewer_id': '1234567890',
                        'server_id': 2,
                        'app_version': '6.0.1',
                    },
                    fp,
                )
            cn_file = os.path.join(user_dir, 'cn1.json')
            with open(cn_file, 'w', encoding='utf-8') as fp:
                json.dump({'username': 'u', 'password': 'p', 'channel': '官服'}, fp)

            count = migrate_accounts(tmpdir)
            self.assertEqual(count, 1)
            self.assertTrue(os.path.exists(tw_file + '.bak-tw'))
            with open(tw_file, 'r', encoding='utf-8') as fp:
                migrated = json.load(fp)
            self.assertEqual(
                migrated['password'],
                '00112233-4455-6677-8899-aabbccddeeff:1234567890:2',
            )
            self.assertNotIn('viewer_id', migrated)
            self.assertNotIn('server_id', migrated)
            self.assertNotIn('app_version', migrated)

            # Second run is a no-op
            self.assertEqual(migrate_accounts(tmpdir), 0)

    def test_deckdata_enum_compat_under_tw_and_cn(self):
        from autopcr.model.common import DeckData

        token = tw_region.set_region(tw_region.REGION_TW)
        try:
            deck = DeckData.model_validate({'deck_number': 9999})
            self.assertEqual(int(deck.deck_number), 9999)
        finally:
            tw_region.reset_region(token)

        with self.assertRaises(Exception):
            DeckData.model_validate({'deck_number': 9999})

    def test_accountmgr_installs_tw_channel_and_sdk(self):
        import autopcr.constants
        import autopcr.module.accountmgr  # noqa: F401
        import autopcr.sdk.sdkclients

        self.assertIn('台服', autopcr.constants.CHANNEL_OPTION)
        self.assertIs(autopcr.sdk.sdkclients.sdkclients['台服'], twsdkclient)

    def test_enter_and_exit_account_region_scoping(self):
        from autopcr.tw import hooks

        acc = SimpleNamespace(data=SimpleNamespace(channel='台服'))

        async def _run():
            with patch('autopcr.tw.db.ensure_loaded', new=AsyncMock(return_value=1)):
                self.assertEqual(tw_region.get_region(), tw_region.REGION_CN)
                await hooks.enter_account(acc)
                self.assertEqual(tw_region.get_region(), tw_region.REGION_TW)
                hooks.exit_account(acc)
                self.assertEqual(tw_region.get_region(), tw_region.REGION_CN)

        asyncio.run(_run())

    def test_transfer_server_id_validation(self):
        from autopcr.tw import transfer

        with self.assertRaises(transfer.TransferError):
            asyncio.run(transfer.bind('9123456789', 'Abcd1234'))
        with self.assertRaises(transfer.TransferError):
            asyncio.run(transfer.bind('0123456789', 'Abcd1234'))

    def test_transfer_pending_roundtrip_and_clear(self):
        from autopcr.tw import transfer

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(transfer, 'PENDING_DIR', tmpdir):
                # No pending dir contents -> returns 0 safely
                self.assertEqual(transfer.clear_pending_for('00112233-4455-6677-8899-aabbccddeeff'), 0)

                record = {
                    'udid': '00112233-4455-6677-8899-aabbccddeeff',
                    'short_udid': '123456',
                    'signup_viewer_id': 1000000001,
                    'chained_viewer_id': 1000000002,
                    'server_id': 1,
                }
                transfer._write_pending('1234567890', record)
                self.assertEqual(transfer._read_pending('1234567890'), record)

                creds = transfer._recover_from_pending('1234567890')
                self.assertEqual(creds.short_udid, '123456')
                self.assertEqual(creds.viewer_id, '1000000002')
                self.assertEqual(creds.server_id, 1)

                removed = transfer.clear_pending_for('00112233-4455-6677-8899-aabbccddeeff')
                self.assertEqual(removed, 1)
                self.assertIsNone(transfer._read_pending('1234567890'))

        # Non-existent pending dir returns cleanly
        with patch.object(transfer, 'PENDING_DIR', os.path.join(tmpdir, 'missing')):
            self.assertEqual(transfer.clear_pending_for('00112233-4455-6677-8899-aabbccddeeff'), 0)

    def test_transfer_headers_udid_and_param(self):
        from autopcr.tw import transfer

        udid = '00112233-4455-6677-8899-aabbccddeeff'
        packed = b'payload'
        state = transfer._TransferState(udid=udid, server_id=1, viewer_id=0, short_udid='0')

        expected_zero_param = sha1(
            (udid + '/tool/check_agreement' + b64encode(packed).decode('ascii')).encode('utf-8')
        ).hexdigest()
        h_agree = transfer._build_headers(state, 'tool/check_agreement', packed)
        self.assertIn('UDID', h_agree)
        self.assertNotIn('SID', h_agree)
        self.assertEqual(h_agree['PARAM'], expected_zero_param)

        h_signup = transfer._build_headers(state, 'tool/signup', packed)
        self.assertIn('UDID', h_signup)

        state.viewer_id = 1234567890
        state.sid = 'raw-sid'
        h_get = transfer._build_headers(state, 'account/get_by_transition_code', packed)
        self.assertNotIn('UDID', h_get)
        self.assertEqual(h_get['SID'], 'raw-sid')
        expected_nonzero_param = sha1(
            (udid + '/account/get_by_transition_code' + b64encode(packed).decode('ascii') + '1234567890').encode('utf-8')
        ).hexdigest()
        self.assertEqual(h_get['PARAM'], expected_nonzero_param)

        h_chain = transfer._build_headers(state, 'account/chain_by_transition_code', packed)
        self.assertNotIn('UDID', h_chain)

    def test_ensure_loaded_never_downgrades(self):
        orig_current = tw_db._current
        orig_highest = tw_db._highest_resource_version
        orig_last = tw_db._last_resource_version
        orig_checked = tw_db._checked_at
        orig_tw_db = tw_region.router._tw_db if tw_region.router is not None else None

        calls = []
        with tempfile.TemporaryDirectory() as tmpdir:
            async def fake_update(resource_version=None, allow_mirror=True):
                calls.append(resource_version)
                ver = int(resource_version)
                path = os.path.join(tmpdir, f'{ver:08d}.db')
                if not os.path.exists(path):
                    with closing(sqlite3.connect(path)) as conn:
                        for table in tw_db.TW_REQUIRED_TABLES:
                            conn.execute(f'CREATE TABLE {table} (id INTEGER PRIMARY KEY)')
                        conn.commit()
                return ver, path

            tw_db._current = None
            tw_db._highest_resource_version = None
            tw_db._last_resource_version = None
            tw_db._checked_at = 0.0
            try:
                with (
                    patch.object(tw_db, '_tw_db_dir', return_value=tmpdir),
                    patch.object(tw_db, '_update_tw_database', side_effect=fake_update),
                    patch.object(tw_db, 'conform_schema', lambda path: None),
                ):
                    v1 = asyncio.run(tw_db.ensure_loaded('00620005'))
                    v2 = asyncio.run(tw_db.ensure_loaded())
                    v3 = asyncio.run(tw_db.ensure_loaded('00620001'))

                self.assertEqual(v1, 620005)
                self.assertEqual(v2, 620005)
                self.assertEqual(v3, 620005)
                self.assertEqual(tw_db._current.ver, 620005)
                self.assertNotIn('00620001', calls)
            finally:
                if tw_db._current is not None and tw_db._current is not orig_current:
                    tw_db._current.dispose()
                tw_db._current = orig_current
                tw_db._highest_resource_version = orig_highest
                tw_db._last_resource_version = orig_last
                tw_db._checked_at = orig_checked
                if tw_region.router is not None:
                    tw_region.router._tw_db = orig_tw_db

    def test_pool_key_changes_with_udid(self):
        from autopcr.core.sdkclient import account, platform

        udid_a = '00112233-4455-6677-8899-aabbccddeeff'
        udid_b = '11112233-4455-6677-8899-aabbccddeeff'
        sdk_a1 = twsdkclient(account('123456', f'{udid_a}:1234567890:1', platform.Android))
        sdk_a2 = twsdkclient(account('123456', f'{udid_a}:1234567890:1', platform.Android))
        sdk_b = twsdkclient(account('123456', f'{udid_b}:1234567890:1', platform.Android))

        self.assertEqual(sdk_a1.account, sdk_a2.account)
        self.assertNotEqual(sdk_a1.account, sdk_b.account)
        self.assertNotIn(udid_a, sdk_a1.account)
        self.assertNotIn(udid_b, sdk_b.account)

    def test_normalize_filters_unknown_campaigns(self):
        req = SimpleNamespace(url='load/index')
        with patch('autopcr.tw.client._known_campaign_ids', return_value={1, 2}):
            out = normalize_response(req, {'data': {'campaign_list': [1, 999, 2]}})
        self.assertEqual(out['data']['campaign_list'], [1, 2])

        with patch('autopcr.tw.client._known_campaign_ids', return_value=None):
            out2 = normalize_response(req, {'data': {'campaign_list': [1, 999, 2]}})
        self.assertEqual(out2['data']['campaign_list'], [1, 999, 2])

    def test_room_like_back_tw_skips_3114(self):
        import autopcr.module.accountmgr  # noqa: F401
        from autopcr.core.apiclient import ApiException
        from autopcr.module.modules.room import room_like_back

        class DummyMgr:
            id = 't'

            def get_config(self, key, default=None):
                return default

        mod = room_like_back(DummyMgr())
        fake_tw = TwPoolClientWrapper.__new__(TwPoolClientWrapper)
        fake_tw.room_start = AsyncMock(return_value=None)
        fake_tw.room_like_history = AsyncMock(
            return_value=SimpleNamespace(
                today_like_count=0,
                today_be_liked_count=0,
                be_liked_history=[],
            )
        )
        fake_tw.room_visit = AsyncMock(
            return_value=SimpleNamespace(
                room_user_info=SimpleNamespace(
                    viewer_id=1001,
                    name='TestUser',
                    today_like_flag=0,
                )
            )
        )
        fake_tw.room_like = AsyncMock(
            side_effect=ApiException('满了', 5, 3114)
        )
        fake_tw.serialize_reward_summary = AsyncMock(return_value='')

        asyncio.run(mod.do_task(fake_tw))
        self.assertEqual(fake_tw.room_like.await_count, 30)
        self.assertTrue(mod.is_warn)

    def test_normalize_inserts_missing_dungeon_type(self):
        req = SimpleNamespace(url='home/index')
        payload = {
            'data': {
                'dungeon_info': {
                    'rest_challenge_count': [{'dungeon_type': 1, 'count': 1}],
                }
            }
        }
        token = dungeon_type.set(2)
        try:
            out = normalize_response(req, payload)
        finally:
            dungeon_type.reset(token)

        counts = out['data']['dungeon_info']['rest_challenge_count']
        self.assertEqual(counts[0], {'dungeon_type': 2, 'count': 0})
        self.assertIn({'dungeon_type': 1, 'count': 1}, counts)

    def test_on_account_update_username_only(self):
        from autopcr.tw import hooks

        existing = SimpleNamespace(
            channel='台服',
            username='123456',
            password='00112233-4455-6677-8899-aabbccddeeff:1234567890:1',
        )
        err = asyncio.run(
            hooks.on_account_update(
                existing, {'username': 'abc', 'password': '********'}
            )
        )
        self.assertIsNotNone(err)

        ok = asyncio.run(
            hooks.on_account_update(
                existing, {'username': '333444', 'password': '********'}
            )
        )
        self.assertIsNone(ok)


if __name__ == '__main__':
    unittest.main()
