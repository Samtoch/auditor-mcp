"""Connection lifecycle checks without accessing a real database."""

from unittest.mock import MagicMock, patch

import psycopg2
import pytest

from app.storage.postgres import PostgresClient


@pytest.fixture
def client(tmp_path, monkeypatch):
    for name in ("DATABASE_URL", "PGUSER", "PGPASSWORD"):
        monkeypatch.delenv(name, raising=False)
    env_file = tmp_path / ".env.local"
    env_file.write_text("DATABASE_URL=postgresql://localhost/test\nPGUSER=test\nPGPASSWORD=secret\n")
    return PostgresClient(env_file)


def test_lazy_connection_and_reuse(client):
    conn = MagicMock(closed=0)
    with patch("app.storage.postgres.psycopg2.connect", return_value=conn) as connect:
        connect.assert_not_called()
        with client.session():
            pass
        with client.session():
            pass
        connect.assert_called_once_with(
            "postgresql://localhost/test", connect_timeout=10, user="test", password="secret"
        )
        conn.cursor.return_value.__enter__.return_value.execute.assert_called_once_with("SELECT 1")
        client.close()
        conn.close.assert_called_once()


@pytest.mark.parametrize("closed", [0, 1])
def test_reconnects_before_session(client, closed):
    stale = MagicMock(closed=closed)
    stale.cursor.side_effect = psycopg2.OperationalError("disconnected")
    client._connection = stale
    fresh = MagicMock(closed=0)
    with patch("app.storage.postgres.psycopg2.connect", return_value=fresh) as connect:
        with client.session():
            pass
        connect.assert_called_once()
        assert client._connection is fresh


def test_failed_session_propagates_without_retry(client):
    conn = MagicMock(closed=0)
    conn.__exit__.return_value = False
    with patch("app.storage.postgres.psycopg2.connect", return_value=conn) as connect:
        with pytest.raises(ValueError, match="failed"), client.session():
            raise ValueError("failed")
        assert conn.__exit__.call_args.args[0] is ValueError
        connect.assert_called_once()


def test_supabase_uses_database_url_and_ssl(tmp_path, monkeypatch):
    for name in ("DATABASE_URL", "PGUSER", "PGPASSWORD", "PGSSLMODE"):
        monkeypatch.delenv(name, raising=False)
    env_file = tmp_path / ".env.local"
    dsn = "postgresql://postgres:db-password@db.example.supabase.co:5432/postgres"
    env_file.write_text(
        f"DATABASE_URL={dsn}\n"
        "NEXT_PUBLIC_SUPABASE_URL=https://example.supabase.co\n"
        "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY=sb_publishable_example\n"
    )
    client = PostgresClient(env_file)
    with patch("app.storage.postgres.psycopg2.connect", return_value=MagicMock(closed=0)) as connect:
        with client.session():
            pass
        connect.assert_called_once_with(dsn, connect_timeout=10, sslmode="require")


def test_preserves_stronger_ssl(tmp_path, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("PGSSLMODE", raising=False)
    env_file = tmp_path / ".env.local"
    env_file.write_text("DATABASE_URL=postgresql://db.example/postgres?sslmode=verify-full\n")
    assert PostgresClient(env_file)._options["sslmode"] == "verify-full"


@pytest.mark.parametrize("dsn", [None, "https://example.supabase.co/secret-value"])
def test_rejects_missing_or_http_database_url(tmp_path, monkeypatch, dsn):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    env_file = tmp_path / ".env.local"
    env_file.write_text(f"DATABASE_URL={dsn}\n" if dsn else "")
    with pytest.raises(ValueError) as exc:
        PostgresClient(env_file)
    assert "secret-value" not in str(exc.value)
