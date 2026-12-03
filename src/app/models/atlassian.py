from dataclasses import dataclass

@dataclass(frozen=True)
class AtlassianEntry:
    access_token: str
    expires_in: int
    scope: str
    token_type: str
