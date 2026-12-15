"""Typed client for the internal OPA enforcement decision."""

from typing import Literal

import httpx
from pydantic import BaseModel, Field


class EnforcementDecision(BaseModel):
    effect: Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]
    reason_codes: list[str] = Field(min_length=1)
    matched_policy_ids: list[str]
    policy_version: int | None = Field(ge=1)


class RiskFindingDecision(BaseModel):
    control_id: Literal["confluence-anonymous-space-view"]
    version: Literal[1]
    severity: Literal["medium"]


class OpaClient:
    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    async def decide(self, context: dict) -> EnforcementDecision:
        try:
            response = await self._client.post(
                "/v1/data/moko/enforcement/decision",
                json={"input": context},
                timeout=2.0,
                follow_redirects=False,
            )
            response.raise_for_status()
            return EnforcementDecision.model_validate(response.json()["result"], strict=True)
        except (httpx.HTTPError, ValueError, TypeError, KeyError):
            return EnforcementDecision(
                effect="BLOCK",
                reason_codes=["OPA_DECISION_UNAVAILABLE"],
                matched_policy_ids=[],
                policy_version=None,
            )

    async def risk_findings(self, context: dict) -> list[RiskFindingDecision] | None:
        try:
            response = await self._client.post(
                "/v1/data/moko/risk/findings", json={"input": context},
                timeout=2.0, follow_redirects=False,
            )
            response.raise_for_status()
            findings = response.json()["result"]
            if not isinstance(findings, list) or len(findings) > 1:
                return None
            return [RiskFindingDecision.model_validate(item, strict=True) for item in findings]
        except (httpx.HTTPError, ValueError, TypeError, KeyError):
            return None
