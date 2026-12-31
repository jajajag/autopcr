from enum import Enum, IntEnum
from typing import Dict, Tuple, Type

from .region import REGION_TW, get_region


_PSEUDO_CACHE: Dict[Tuple[Type[IntEnum], int], IntEnum] = {}
_PATCHED = False


def _make_missing(cls: Type[IntEnum]):
    @classmethod
    def _missing_(enum_cls, value):
        if (
            get_region() == REGION_TW
            and isinstance(value, int)
            and not isinstance(value, bool)
            and value > 0
        ):
            cache_key = (enum_cls, value)
            member = _PSEUDO_CACHE.get(cache_key)
            if member is None:
                member = int.__new__(enum_cls, value)
                member._name_ = f'UNKNOWN_{value}'
                member._value_ = value
                _PSEUDO_CACHE[cache_key] = member
            return member
        return None

    return _missing_


def patch_enums() -> None:
    """Allow unknown positive IntEnum values only while region is TW."""
    global _PATCHED
    if _PATCHED:
        return

    from ..model import enums

    for obj in vars(enums).values():
        if (
            isinstance(obj, type)
            and issubclass(obj, IntEnum)
            and obj is not IntEnum
            and getattr(obj._missing_, '__func__', obj._missing_)
            is Enum._missing_.__func__
        ):
            obj._missing_ = _make_missing(obj)
    _PATCHED = True
