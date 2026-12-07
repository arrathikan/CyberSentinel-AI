"""MCP protocol tests with explicitly synthetic security records."""

import asyncio
import os
import secrets
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from mcp import Client
from psycopg import sql
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.app.api.drift import model_key
from backend.app.database.models import (
    DriftReference,
    DriftReport,
    Incident,
    IncidentAlert,
    Prediction,
    SecurityAlert,
    ThreatIndicator,
    ThreatIntelLink,
    ThreatIntelObservation,
)
from backend.app.mcp_client.security_client import (
    SecurityClientError,
    call_tool,
    connect_security_tools,
    discover_tools,
)
from backend.app.ml.drift import model_identity
from backend.mcp_servers import server as module

TABLES = (
    "predictions, security_alerts, incidents, incident_alerts, drift_references, "
    "drift_reports, drift_feature_results, threat_indicators, threat_intel_observations, threat_intel_links"
)


def test_stdio_negotiation_discovery_and_validation():
    async def exercise():
        env = {"SECURITY_MCP_SCOPES": "", "SECURITY_MCP_DATABASE_URL": ""}
        async with connect_security_tools(environment=env) as client:
            assert client.protocol_version
            tools = await discover_tools(client)
            names = {tool.name for tool in tools}
            assert len(names) == 17
            assert {
                "lookup_ip_reputation", "lookup_domain_reputation", "get_incident_threat_intelligence"
            }.issubset(names)
            assert all(tool.annotations.read_only_hint for tool in tools)
            assert (await call_tool(client, "get_alert", {"alert_id": 1}))[
                "status"
            ] == "forbidden"
            assert (await call_tool(client, "lookup_ip_reputation", {"ip": "8.8.8.8"}))[
                "status"
            ] == "forbidden"
            for name in ("get_incident_timeline", "get_incident_evidence"):
                assert (await call_tool(client, name, {"incident_id": 1}))[
                    "status"
                ] == "unsupported"
            assert (await call_tool(client, "get_recent_logs"))[
                "status"
            ] == "unsupported"
            for invalid in (0, -1, "1 OR 1=1"):
                with pytest.raises(SecurityClientError, match="Invalid"):
                    await call_tool(client, "get_alert", {"alert_id": invalid})
                assert (
                    await client.call_tool("get_alert", {"alert_id": invalid})
                ).is_error
            with pytest.raises(SecurityClientError, match="Invalid"):
                await call_tool(
                    client, "list_incident_alerts", {"incident_id": 1, "limit": 51}
                )
            with pytest.raises(SecurityClientError, match="Unknown"):
                await call_tool(client, "delete_incident", {"incident_id": 1})

    asyncio.run(exercise())


def test_database_unavailable_without_leaking_details(monkeypatch):
    monkeypatch.setenv("SECURITY_MCP_SCOPES", "incidents")
    monkeypatch.setattr(module, "reader_engine", lambda: None)
    assert module.get_incident(1).status == "unavailable"

    def fail():
        raise SQLAlchemyError("example-private-driver-value")

    monkeypatch.setattr(module, "reader_engine", fail)
    assert (
        "example-private-driver-value" not in module.get_incident(1).model_dump_json()
    )


def test_client_timeout_is_sanitized(monkeypatch):
    async def exercise():
        async with Client(module.server) as client:

            async def timeout(*args, **kwargs):
                raise TimeoutError("private backend information")

            monkeypatch.setattr(Client, "call_tool", timeout)
            with pytest.raises(SecurityClientError, match="failed or timed out"):
                await call_tool(client, "get_incident", {"incident_id": 1})

    asyncio.run(exercise())


@pytest.fixture
def postgres_reader():
    url = os.getenv("STEP9C_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Requires a disposable migrated PostgreSQL database")
    engine = create_engine(url)
    role = "mcp_test_" + secrets.token_hex(6)
    password = secrets.token_urlsafe(24)
    role_id = sql.Identifier(role)
    with engine.begin() as connection:
        with connection.connection.driver_connection.cursor() as cursor:
            cursor.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    role_id, sql.Literal(password)
                )
            )
            cursor.execute(
                sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role_id)
            )
            cursor.execute(
                sql.SQL("GRANT SELECT ON " + TABLES + " TO {}").format(role_id)
            )
    reader = make_url(url).set(username=role, password=password)
    try:
        yield engine, reader
    finally:
        with engine.begin() as connection:
            with connection.connection.driver_connection.cursor() as cursor:
                cursor.execute(sql.SQL("DROP OWNED BY {}").format(role_id))
                cursor.execute(sql.SQL("DROP ROLE {}").format(role_id))
        engine.dispose()


def test_restricted_postgresql_tools(postgres_reader, monkeypatch):
    engine, reader = postgres_reader
    model = SimpleNamespace(
        model_name="Synthetic fixture",
        model_version="test",
        artifact_sha256="fixture",
        features=["score"],
        threshold=0.5,
    )
    now = datetime.now(timezone.utc)
    reference_id = secrets.token_hex(32)
    with Session(engine) as db, db.begin():
        prediction = Prediction(
            model_name=model.model_name, prediction=1, attack_score=0.99
        )
        incident = Incident(
            correlation_key="private-digest",
            title="Synthetic fixture",
            status="open",
            severity="critical",
            first_seen_at=now,
            last_seen_at=now,
            created_at=now,
            updated_at=now,
        )
        db.add_all([prediction, incident])
        db.flush()
        alert = SecurityAlert(prediction_id=prediction.id, severity="critical")
        db.add(alert)
        db.flush()
        ids = (incident.id, alert.id, prediction.id)
        db.add(
            IncidentAlert(
                incident_id=incident.id,
                alert_id=alert.id,
                correlation_reason="Synthetic fixture match",
                observed_at=now,
                created_at=now,
            )
        )
        db.add(
            DriftReference(
                id=reference_id,
                model_key=model_key(model_identity(model)),
                metadata_json={},
                created_at=now,
            )
        )
        db.flush()
        db.add(
            DriftReport(
                reference_id=reference_id,
                window_start=now - timedelta(minutes=1),
                window_end=now,
                sample_count=200,
                source="synthetic",
                status="stable",
                drifted_feature_count=0,
                policy={},
                created_at=now,
            )
        )

    restricted = create_engine(reader)
    with restricted.connect() as connection:
        with pytest.raises(SQLAlchemyError):
            connection.execute(
                text("UPDATE incidents SET status = 'closed' WHERE false")
            )
        connection.rollback()
        with pytest.raises(SQLAlchemyError):
            connection.execute(text("SELECT slot FROM drift_samples LIMIT 1"))

    async def exercise():
        env = {
            "SECURITY_MCP_DATABASE_URL": reader.render_as_string(hide_password=False),
            "SECURITY_MCP_SCOPES": "incidents,models",
        }
        async with connect_security_tools(environment=env) as client:
            summary = await call_tool(client, "get_incident", {"incident_id": ids[0]})
            assert summary["related_alert_count"] == 1
            assert summary["source_references"] == [
                f"urn:cybersentinel:incident:{ids[0]}"
            ]
            assert "private-digest" not in str(summary)
            members = await call_tool(
                client, "list_incident_alerts", {"incident_id": ids[0], "limit": 1}
            )
            assert members["items"][0]["attack_score"] == 0.99
            alert = await call_tool(client, "get_alert", {"alert_id": ids[1]})
            assert alert["prediction"]["id"] == ids[2]
            assert alert["incident"]["incident"]["id"] == ids[0]
            prediction = await call_tool(
                client, "get_prediction", {"prediction_id": ids[2]}
            )
            assert prediction["label"] == "Attack"
            missing = await call_tool(client, "get_alert", {"alert_id": 2147483647})
            assert missing["status"] == "not_found"
            result = await call_tool(
                client,
                "search_incidents",
                {
                    "start": (now - timedelta(minutes=2)).isoformat(),
                    "end": (now + timedelta(minutes=1)).isoformat(),
                    "status": "open",
                    "severity": "critical",
                    "limit": 50,
                },
            )
            assert any(item["id"] == ids[0] for item in result["items"])

        monkeypatch.setattr(module, "reader_engine", lambda: restricted)
        monkeypatch.setattr(module, "predictor", lambda: model)
        monkeypatch.setenv("SECURITY_MCP_SCOPES", "models")
        monkeypatch.setenv("DRIFT_SOURCE", "synthetic")
        async with Client(module.server) as client:
            assert (await call_tool(client, "get_model_info"))["feature_count"] == 1
            assert (await call_tool(client, "get_drift_summary"))["report"][
                "reference_id"
            ] == reference_id
        timeout = module.run_read(
            "test_timeout", "models", lambda db: db.execute(text("SELECT pg_sleep(3)"))
        )
        assert timeout.status == "timeout"

    try:
        asyncio.run(exercise())

        with Session(engine) as db:
            assert (
                db.scalar(select(Incident.status).where(Incident.id == ids[0]))
                == "open"
            )
            assert db.get(SecurityAlert, ids[1]).prediction_id == ids[2]
    finally:
        restricted.dispose()


@pytest.fixture
def synthetic_log_adapter():
    """Test-only rows exercise a future bounded log-source contract."""
    timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    records = [
        {"source": "synthetic", "host": "fixture-a", "observed_at": timestamp},
        {
            "source": "synthetic",
            "host": "fixture-b",
            "observed_at": timestamp + timedelta(minutes=1),
        },
    ]

    def get_recent(start, end, *, host=None, limit=20):
        if (
            not timedelta(0) < end - start <= timedelta(hours=24)
            or not 1 <= limit <= 50
        ):
            raise ValueError("Invalid synthetic log query bounds")
        return [
            row
            for row in records
            if start <= row["observed_at"] < end
            and (host is None or row["host"] == host)
        ][:limit]

    return get_recent


def test_synthetic_log_adapter_is_bounded_and_unpublished(synthetic_log_adapter):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = synthetic_log_adapter(
        start, start + timedelta(hours=1), host="fixture-b", limit=1
    )
    assert len(rows) == 1 and rows[0]["source"] == "synthetic"
    with pytest.raises(ValueError):
        synthetic_log_adapter(start, start + timedelta(hours=25))
    assert module.get_recent_logs().status == "unsupported"


def test_read_only_mcp_threat_intelligence(postgres_reader):
    engine, reader = postgres_reader
    now = datetime.now(timezone.utc)
    with Session(engine) as db, db.begin():
        incident = Incident(
            correlation_key="intel-fixture", title="Mocked provider fixture",
            status="open", severity="medium", first_seen_at=now, last_seen_at=now,
            created_at=now, updated_at=now,
        )
        domain = ThreatIntelObservation(
            provider="virustotal", status="found", started_at=now, observed_at=now,
            expires_at=now + timedelta(minutes=15), signals={"analysis_stats": {"suspicious": 1}},
            indicator=ThreatIndicator(value="www.icann.org", kind="domain", created_at=now),
        )
        ip = ThreatIntelObservation(
            provider="abuseipdb", status="found", started_at=now, observed_at=now,
            expires_at=now + timedelta(minutes=15), signals={"score": 7},
            indicator=ThreatIndicator(value="9.9.9.10", kind="ipv4", created_at=now),
        )
        db.add_all([incident, domain, ip])
        db.flush()
        incident_id, domain_id = incident.id, domain.id
        db.add(ThreatIntelLink(observation_id=domain_id, incident_id=incident_id))

    async def exercise():
        env = {
            "SECURITY_MCP_DATABASE_URL": reader.render_as_string(hide_password=False),
            "SECURITY_MCP_SCOPES": "threat_intelligence",
        }
        async with connect_security_tools(environment=env) as client:
            result = await call_tool(
                client, "lookup_domain_reputation", {"domain": "WWW.ICANN.ORG."}
            )
            assert (
                result["items"][0]["source_reference"]
                == f"urn:cybersentinel:threat-intel:{domain_id}"
            )
            lookup = await call_tool(client, "lookup_ip_reputation", {"ip": "9.9.9.10"})
            assert lookup["items"][0]["signals"]["score"] == 7
            assert (
                await call_tool(client, "lookup_ip_reputation", {"ip": "10.0.0.1"})
            )["status"] == "invalid_request"
            assert (
                await call_tool(
                    client,
                    "lookup_domain_reputation",
                    {"domain": "no-evidence.iana.org"},
                )
            )["status"] == "no_record"
            details = await call_tool(
                client, "get_incident_threat_intelligence", {"incident_id": incident_id}
            )
            assert details["total"] == 1 and details["items"][0]["id"] == domain_id

    asyncio.run(exercise())
