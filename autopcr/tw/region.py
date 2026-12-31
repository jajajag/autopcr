from contextvars import ContextVar, Token
from typing import Any, Optional


REGION_CN = "cn"
REGION_TW = "tw"

_current_region: ContextVar[str] = ContextVar(
    "autopcr_current_region", default=REGION_CN
)


def get_region() -> str:
    return _current_region.get()


def set_region(region: str) -> Token:
    if region not in (REGION_CN, REGION_TW):
        raise ValueError(f"Unsupported region: {region}")
    return _current_region.set(region)


def reset_region(token: Token) -> None:
    _current_region.reset(token)


class DatabaseRouter:
    """Context-local database facade routing between CN and TW databases."""

    def __init__(self, cn_db: Any):
        self._cn_db = cn_db
        self._tw_db: Optional[Any] = None

    def set_tw(self, db_obj: Any) -> None:
        self._tw_db = db_obj

    def get(self, region: Optional[str] = None) -> Any:
        active = region or get_region()
        if active == REGION_TW:
            if self._tw_db is None:
                raise ValueError("台服数据库未初始化完成，请稍等片刻")
            return self._tw_db
        return self._cn_db

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self.get(), name)
        if callable(attr):
            def routed(*args, **kwargs):
                return getattr(self.get(), name)(*args, **kwargs)
            return routed
        return attr


router: Optional[DatabaseRouter] = None


def route_db(cn_db: Any) -> DatabaseRouter:
    global router
    router = DatabaseRouter(cn_db)
    return router
