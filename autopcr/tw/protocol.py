from ..model.modelbase import Request, ResponseBase


class TwCheckGameStartResponse(ResponseBase):
    now_tutorial: bool = False
    bundle_ver: str = None


class TwCheckGameStartRequest(Request[TwCheckGameStartResponse]):
    app_type: int = None
    campaign_data: str = None
    campaign_sign: str = None
    campaign_user: int = None
    adid: str = None
    endpointArn: str = None
    countrycode: str = None
    FOXYOROKOBINODANCE: str = None
    FOXYOROKOBINOMAI: str = None

    @property
    def url(self) -> str:
        return "check/game_start"
