import os


TWSDK = '台服'
PASSWORD_SALT = 'r!I@nt8e5i='

TW_UNITY_VERSION = os.getenv('AUTOPCR_TW_UNITY_VERSION', '6000.0.58f2')
TW_CURL_VERSION = os.getenv('AUTOPCR_TW_CURL_VERSION', '8.10.1-DEV')
TW_USE_SYSTEM_PROXY = os.getenv(
    'AUTOPCR_TW_USE_SYSTEM_PROXY', 'false'
).strip().lower() in {'1', 'true', 'yes', 'on'}
TW_CARRIER = os.getenv('AUTOPCR_TW_CARRIER', '')


def _read_float_env(*names: str, default: float) -> float:
    for name in names:
        raw = os.getenv(name)
        if raw is not None and raw.strip() != '':
            return float(raw)
    return default


TW_API_CALL_INTERVAL = max(
    0.0,
    _read_float_env(
        'AUTOPCR_TW_API_CALL_INTERVAL',
        'AUTOPCR_API_CALL_INTERVAL',
        default=0.5,
    ),
)
TW_DAILY_API_CALL_INTERVAL = max(
    TW_API_CALL_INTERVAL,
    _read_float_env(
        'AUTOPCR_TW_DAILY_API_CALL_INTERVAL',
        'AUTOPCR_DAILY_API_CALL_INTERVAL',
        default=1.0,
    ),
)

TW_HEADERS = {
    'Accept-Encoding': 'deflate, gzip',
    'User-Agent': f'UnityPlayer/{TW_UNITY_VERSION} (UnityWebRequest/1.0, libcurl/{TW_CURL_VERSION})',
    'Content-Type': 'application/octet-stream',
    'Expect': '100-continue',
    'X-Unity-Version': TW_UNITY_VERSION,
    'APP-VER': os.getenv('AUTOPCR_TW_APP_VERSION', '6.0.1'),
    'BATTLE-LOGIC-VERSION': '4',
    'BUNDLE-VER': '',
    'DEVICE': '2',
    'DEVICE-ID': os.getenv('AUTOPCR_TW_DEVICE_ID', '').strip(),
    'DEVICE-NAME': 'OPPO PCRM00',
    'GRAPHICS-DEVICE-NAME': 'Adreno (TM) 640',
    'IP-ADDRESS': '10.0.2.15',
    'KEYCHAIN': '',
    'LOCALE': 'Jpn',
    'PLATFORM-OS-VERSION': 'Android OS 5.1.1 / API-22 (LMY48Z/rel.se.infra.20200612.100533)',
    'REGION-CODE': '',
    'RES-VER': os.getenv('AUTOPCR_TW_RES_VERSION', '00620001'),
    'platform': '2',
}
