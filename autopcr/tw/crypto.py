from base64 import b64decode, b64encode
from hashlib import md5, sha1
from random import randint
from typing import Any, Tuple

from Crypto.Cipher import AES
from msgpack import packb, unpackb

from .constants import PASSWORD_SALT


_HEX = '0123456789abcdef'
_ENC_DIGITS = '12345678'
_REDACTED_KEYS = {
    'access-key',
    'authorization',
    'challenge',
    'cookie',
    'device-id',
    'param',
    'password',
    'seccode',
    'set-cookie',
    'short-udid',
    'sid',
    'token',
    'udid',
    'validate',
    'viewer-id',
}


def create_key() -> bytes:
    return bytes(ord(_HEX[randint(0, 15)]) for _ in range(32))


def iv_for(udid: str) -> bytes:
    return udid.replace('-', '')[:16].encode('utf-8')


def _pad_pkcs7(data: bytes) -> bytes:
    n = 16 - (len(data) % 16)
    return data + bytes([n]) * n


def _unpad_pkcs7(data: bytes) -> bytes:
    if not data:
        raise ValueError('Empty decrypted payload')
    pad = data[-1]
    if pad < 1 or pad > 16 or pad > len(data):
        raise ValueError('Invalid PKCS7 padding length')
    return data[:-pad]


def encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    aes = AES.new(key, AES.MODE_CBC, iv)
    return aes.encrypt(_pad_pkcs7(data)) + key


def decrypt_response(raw_b64: bytes, iv: bytes) -> Tuple[Any, bytes]:
    raw = b64decode(raw_b64.decode('utf-8'))
    key = raw[-32:]
    ciphertext = raw[:-32]
    aes = AES.new(key, AES.MODE_CBC, iv)
    plaintext = _unpad_pkcs7(aes.decrypt(ciphertext))
    return unpackb(plaintext, strict_map_key=False), key


def pack_body(payload: object, key: bytes, iv: bytes) -> Tuple[bytes, bytes]:
    packed = packb(payload, use_bin_type=False)
    return encrypt(packed, key, iv), packed


def _rand_digit() -> str:
    return _ENC_DIGITS[randint(0, 7)]


def encode_identifier(value: str) -> str:
    """Encode SHORT-UDID or UDID matching Cute.Core.CryptographerForElements.encode."""
    body = []
    for char in value:
        body.append(_rand_digit())
        body.append(_rand_digit())
        body.append(chr(ord(char) + 10))
        body.append(_rand_digit())
    tail = ''.join(_rand_digit() for _ in range(32))
    return f'{len(value):04x}' + ''.join(body) + tail


def make_param(udid: str, path: str, packed: bytes, viewer_id: Any) -> str:
    api_path = '/' + path.lstrip('/')
    vid_int = int(viewer_id or 0)
    vid_part = str(vid_int) if vid_int != 0 else ''
    raw = udid + api_path + b64encode(packed).decode('ascii') + vid_part
    return sha1(raw.encode('utf-8')).hexdigest()


def password_hash(raw_password: str) -> str:
    return md5((raw_password + PASSWORD_SALT).encode('utf-8')).hexdigest()


def initial_sid(viewer_id: Any, udid: str) -> str:
    return md5((str(viewer_id) + udid + PASSWORD_SALT).encode('utf-8')).hexdigest()


def redact(obj: Any) -> Any:
    """Redact reusable TW session identifiers from diagnostic output."""
    if isinstance(obj, dict):
        redacted = {}
        for key, value in obj.items():
            normalized = str(key).lower().replace('_', '-')
            if normalized in _REDACTED_KEYS:
                redacted[key] = '<redacted>'
            else:
                redacted[key] = redact(value)
        return redacted
    if isinstance(obj, list):
        return [redact(value) for value in obj]
    return obj
