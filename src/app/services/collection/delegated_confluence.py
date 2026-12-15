"""Use the represented Atlassian account's token for permission checks and reads."""

from urllib.parse import quote
from uuid import UUID

import httpx


class DelegatedConfluence:
    def __init__(self, client: httpx.AsyncClient, token: str) -> None:
        self._client = client
        self._headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    async def _get(self, url: str) -> dict:
        response = await self._client.get(
            url, headers=self._headers, follow_redirects=False, timeout=5
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("Expected a Confluence response object")
        return data

    @staticmethod
    def _space_url(cloud_id: UUID, external_id: int) -> str:
        return f"https://api.atlassian.com/ex/confluence/{cloud_id}/wiki/api/v2/spaces/{external_id}"

    async def can_read(self, cloud_id: UUID, external_id: int, account_id: str) -> bool:
        profile = await self._get("https://api.atlassian.com/me")
        if profile.get("account_id") != account_id:
            return False
        result = await self._get(f"{self._space_url(cloud_id, external_id)}/operations")
        return isinstance(result.get("operations"), list)

    async def read(self, cloud_id: UUID, external_id: int) -> dict[str, str]:
        result = await self._get(self._space_url(cloud_id, external_id))
        metadata = {key: result.get(key) for key in ("id", "key", "name")}
        if not all(isinstance(value, str) and value for value in metadata.values()):
            raise ValueError("Invalid Confluence space metadata")
        if metadata["id"] != str(external_id):
            raise ValueError("Confluence returned a different space")
        return metadata

    async def can_rename(self, cloud_id: UUID, external_id: int, account_id: str) -> bool:
        profile = await self._get("https://api.atlassian.com/me")
        if profile.get("account_id") != account_id:
            return False
        result = await self._get(f"{self._space_url(cloud_id, external_id)}/operations")
        operations = result.get("operations")
        return isinstance(operations, list) and any(
            isinstance(operation, dict)
            and operation.get("operation") == "administer"
            and operation.get("targetType") == "space"
            for operation in operations
        )

    async def rename(self, cloud_id: UUID, space_key: str, name: str) -> None:
        key = quote(space_key, safe="")
        response = await self._client.put(
            f"https://api.atlassian.com/ex/confluence/{cloud_id}/wiki/rest/api/space/{key}",
            headers=self._headers, json={"name": name}, timeout=5, follow_redirects=False,
        )
        response.raise_for_status()
        result = response.json()
        if not isinstance(result, dict) or result.get("key") != space_key:
            raise ValueError("Confluence did not confirm the target space")
        if result.get("name") != name:
            raise ValueError("Confluence did not confirm the requested name")
