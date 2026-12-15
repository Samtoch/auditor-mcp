"""Owner sync orchestration, without external HTTP or database calls."""

import asyncio
from unittest.mock import AsyncMock, Mock, call

import pytest

from app.services.collection.atlassian import AtlassianService
from app.services.collection.external_identities import ExternalIdentityRepository


def service_and_repository(spaces):
    service = AtlassianService("site", "client", "secret", Mock())
    service.list_confluence_spaces = AsyncMock(return_value=spaces)
    service.get_user = AsyncMock(side_effect=lambda owner: {"accountId": owner})
    repository = Mock(spec=ExternalIdentityRepository)
    repository.save_user.side_effect = lambda user: "db-" + user["accountId"]
    return service, repository


def test_saves_unique_owners_and_skips_missing_owners():
    service, repository = service_and_repository([
        {"spaceOwnerId": "a"}, {"spaceOwnerId": "a"}, {"spaceOwnerId": "b"},
        {}, {"spaceOwnerId": None}, {"spaceOwnerId": " "},
    ])
    assert asyncio.run(service.sync_space_owners(repository)) == ["db-a", "db-b"]
    assert service.get_user.await_args_list == [call("a"), call("b")]
    assert repository.save_user.call_args_list == [
        call({"accountId": "a"}), call({"accountId": "b"})
    ]
    assert repository.save_space.call_count == 6


def test_empty_spaces_does_not_save():
    service, repository = service_and_repository([])
    assert asyncio.run(service.sync_space_owners(repository)) == []
    repository.save_user.assert_not_called()
    repository.save_space.assert_not_called()


def test_failed_lookup_does_not_save_user():
    service, repository = service_and_repository([{"spaceOwnerId": "a"}])
    service.get_user.side_effect = RuntimeError("lookup failed")
    with pytest.raises(RuntimeError, match="lookup failed"):
        asyncio.run(service.sync_space_owners(repository))
    repository.save_user.assert_not_called()
    repository.save_space.assert_called_once_with({"spaceOwnerId": "a"})


def test_database_errors_propagate():
    service, repository = service_and_repository([{"spaceOwnerId": "a"}])
    repository.save_user.side_effect = RuntimeError("save failed")
    with pytest.raises(RuntimeError, match="save failed"):
        asyncio.run(service.sync_space_owners(repository))


def test_space_save_failure_stops_sync():
    service, repository = service_and_repository([{"id": "1", "spaceOwnerId": "a"}])
    repository.save_space.side_effect = RuntimeError("space save failed")
    with pytest.raises(RuntimeError, match="space save failed"):
        asyncio.run(service.sync_space_owners(repository))
    service.get_user.assert_not_awaited()
    repository.save_user.assert_not_called()
