"""Connect to Atlassian Cloud using service-account OAuth client credentials."""

from asyncio import Lock, to_thread
from time import monotonic
from urllib.parse import parse_qs, quote, urlsplit

from httpx import AsyncClient

from app.models import AtlassianEntry
from app.services.collection.external_identities import ExternalIdentityRepository


class AtlassianService:
    AUTH_URL = "https://auth.atlassian.com/oauth/token"

    def __init__(
        self,
        cloud_id: str,
        client_id: str,
        client_secret: str,
        http_client: AsyncClient
    )-> None:
        self.cloud_id = cloud_id
        self.client_id = client_id
        self.client_secret = client_secret
        self._http_client = http_client
        
        # Cached access token and expiry time.
        self._access_token: str | None = None
        self._token_expires_at = 0.0
        self._token_lock = Lock()

    async def request_access_tokens(self) -> AtlassianEntry:
        """Request an access token using this service account's credentials."""
        payload = {
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'grant_type': 'client_credentials',
        }
        response = await self._http_client.post(self.AUTH_URL, data=payload, timeout=10.0)
        response.raise_for_status()
        token_data = response.json()
        return AtlassianEntry(
            access_token=token_data["access_token"],
            expires_in=int(token_data["expires_in"]),
            scope=token_data["scope"],
            token_type=token_data["token_type"],
        )

    async def get_access_token(self) -> str:
        """Reuse a cached token, requesting another before it expires."""
        # Each instance must belong to one customer's connection.
        async with self._token_lock:
            if self._access_token is not None and monotonic() < self._token_expires_at:
                return self._access_token

            requested_at = monotonic()
            tokens = await self.request_access_tokens()
            self._access_token = tokens.access_token
            # Allow for request latency and renew slightly ahead of expiry.
            self._token_expires_at = requested_at + max(0, tokens.expires_in - 30)
            return tokens.access_token

    # async def list_jira_projects(self) -> list[dict]:
    #     """Step 5a: fetch projects from the selected Jira site."""
    #     # TODO: Require self.cloud_id to match an accessible site for this connection.
    #     # Use the Jira API through https://api.atlassian.com/ex/jira/{cloud_id}/...
    #     # Choose the current project-list endpoint and required read scopes.
    #     # Send the bearer token and follow pagination until all results are read.
    #     # Handle permission errors, rate limits, timeouts, and upstream failures.
    #     # Criticality selections belong in you policy/storage service.
    #     raise NotImplementedError

    async def list_confluence_spaces(self) -> list[dict]:
        """Return all visible spaces; requires read:space:confluence scope."""
        if not self.cloud_id or not self.cloud_id.strip():
            raise ValueError("A cloud_id is required to list Confluence spaces")

        url = (
            "https://api.atlassian.com/ex/confluence/"
            f"{quote(self.cloud_id, safe='')}/wiki/api/v2/spaces"
        )
        return await self._list_confluence_pages(url)

    async def anonymous_view_permissions(self, external_space_id: int) -> list[str]:
        url = (
            f"https://api.atlassian.com/ex/confluence/{quote(self.cloud_id, safe='')}"
            f"/wiki/api/v2/spaces/{external_space_id}/permissions"
        )
        assignments = await self._list_confluence_pages(url)
        matches = set()
        for assignment in assignments:
            permission_id = assignment["id"]
            principal = assignment["principal"]
            operation = assignment["operation"]
            values = (permission_id, principal["type"], principal["id"],
                      operation["key"], operation["targetType"])
            if not all(isinstance(value, str) and value for value in values):
                raise ValueError("Invalid Confluence permission assignment")
            if values[1:] == ("role", "ANONYMOUS", "read", "space"):
                matches.add(permission_id)
        return sorted(matches)

    async def _list_confluence_pages(self, url: str) -> list[dict]:
        items: list[dict] = []
        params = {"limit": "100"}
        seen_cursors: set[str] = set()

        while True:
            access_token = await self.get_access_token()
            response = await self._http_client.get(
                url,
                params=params,
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
                timeout=10.0,
                follow_redirects=False,
            )
            response.raise_for_status()
            page = response.json()
            results = page["results"]
            if not isinstance(results, list) or any(not isinstance(item, dict) for item in results):
                raise ValueError("Invalid Confluence response: expected a list of objects")
            items.extend(results)

            next_url = response.links.get("next", {}).get("url") or page.get("_links", {}).get("next")
            if not next_url:
                return items

            # Extract only the cursor: never forward credentials to a pagination URL.
            cursor = parse_qs(urlsplit(next_url).query).get("cursor", [None])[0]
            if not cursor or cursor in seen_cursors:
                raise ValueError("Invalid or repeated Confluence pagination cursor")
            seen_cursors.add(cursor)
            params["cursor"] = cursor
            
    async def sync_space_owners(
        self, repository: ExternalIdentityRepository
    ) -> list[str]:
        """Save spaces and unique owners; return the owners' database identity IDs.

        The repository loads the demo integration ID; the caller owns its
        database connection. Each save commits separately; errors propagate, so
        earlier saves remain committed if a later lookup or save fails.
        """
        spaces = await self.list_confluence_spaces()
        # Store spaces even when they have no owner or a later owner lookup fails.
        for space in spaces:
            await to_thread(repository.save_space, space)

        owner_ids = dict.fromkeys(
            space["spaceOwnerId"]
            for space in spaces
            if space.get("spaceOwnerId") and space["spaceOwnerId"].strip()
        )
        identity_ids: list[str] = []
        for owner_id in owner_ids:
            user = await self.get_user(owner_id)
            identity_id = await to_thread(repository.save_user, user)
            identity_ids.append(identity_id)
        return identity_ids

    async def get_user(self, accountId: str) -> dict:
        """Return the Confluence user identified by an account ID (e.g. spaceOwnerId)."""
        if not accountId or not accountId.strip():
            raise ValueError("accountId is required to get user object")
        if not self.cloud_id or not self.cloud_id.strip():
            raise ValueError("A cloud_id is required to get a Confluence user")
        
        url = (
            "https://api.atlassian.com/ex/confluence/"
            f"{quote(self.cloud_id, safe='')}/wiki/rest/api/user"
        )
        
        access_token = await self.get_access_token()
        response = await self._http_client.get(
            url,
            params={"accountId": accountId},
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout=10.0,
            follow_redirects=False,
        )
        response.raise_for_status()
        user = response.json()
        if not isinstance(user, dict):
            raise ValueError("Invalid Confluence user response: expected an object")
        return user
        


