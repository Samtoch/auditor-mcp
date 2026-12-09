"""Repository configuration and SQL parameter checks without database access."""

from unittest.mock import MagicMock

import pytest

from app.services.collection.external_identities import ExternalIdentityRepository

INTEGRATION_ID = "11111111-1111-4111-8111-111111111111"


def test_loads_id_and_passes_it_to_save(tmp_path, monkeypatch):
    monkeypatch.delenv("MOKO_INTEGRATION_ID", raising=False)
    env_file = tmp_path / ".env.local"
    env_file.write_text(f"MOKO_INTEGRATION_ID={INTEGRATION_ID}\n")
    database = MagicMock()
    cursor = database.session.return_value.__enter__.return_value
    cursor.fetchone.return_value = ("identity-id",)
    repository = ExternalIdentityRepository(database, env_file)
    assert repository.save_user({"accountId": "owner", "displayName": "Owner"}) == "identity-id"
    sql, values = cursor.execute.call_args.args
    assert "ON CONFLICT (integration_id, external_id)" in sql
    assert values == (INTEGRATION_ID, "owner", "Owner", None, None)


def test_environment_overrides_file(tmp_path, monkeypatch):
    monkeypatch.setenv("MOKO_INTEGRATION_ID", INTEGRATION_ID)
    env_file = tmp_path / ".env.local"
    env_file.write_text("MOKO_INTEGRATION_ID=invalid\n")
    assert ExternalIdentityRepository(MagicMock(), env_file).integration_id == INTEGRATION_ID


@pytest.mark.parametrize("owner", [None, "owner-id"])
def test_space_upsert_preserves_criticality(tmp_path, monkeypatch, owner):
    monkeypatch.setenv("MOKO_INTEGRATION_ID", INTEGRATION_ID)
    database = MagicMock()
    cursor = database.session.return_value.__enter__.return_value
    cursor.fetchone.return_value = ("space-row-id",)
    repository = ExternalIdentityRepository(database, tmp_path / "missing.env")
    space = {"id": "123", "key": "HR", "name": "Human Resources", "spaceOwnerId": owner}
    assert repository.save_space(space) == "space-row-id"
    sql, values = cursor.execute.call_args.args
    assert "is_critical" not in sql
    assert "criticality_reason" not in sql
    assert "INSERT INTO public.resources" in sql
    assert "ON CONFLICT (integration_id, resource_type, provider_resource_id)" in sql
    assert values == ("123", "HR", "Human Resources", owner, INTEGRATION_ID)


@pytest.mark.parametrize("value", ["", "   ", "not-a-uuid"])
def test_invalid_id_fails_before_database_access(tmp_path, monkeypatch, value):
    monkeypatch.delenv("MOKO_INTEGRATION_ID", raising=False)
    env_file = tmp_path / ".env.local"
    env_file.write_text(f"MOKO_INTEGRATION_ID={value}\n")
    database = MagicMock()
    with pytest.raises(ValueError, match="MOKO_INTEGRATION_ID"):
        ExternalIdentityRepository(database, env_file)
    database.session.assert_not_called()
