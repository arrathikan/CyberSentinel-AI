import asyncio
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.agents.graph import (
    STEP_LIMIT,
    InvestigationReport,
    compile_investigation_graph,
)
from backend.app.database.models import (
    Incident,
    IncidentAlert,
    Investigation,
    Prediction,
    SecurityAlert,
    ThreatIndicator,
    ThreatIntelLink,
    ThreatIntelObservation,
)
from backend.app.services import investigation_service
from backend.tests.test_prediction_alerts import client_and_engine as prediction_fixture

from backend.tests.test_security_mcp import postgres_reader as reader_fixture

client_and_engine = prediction_fixture
postgres_reader = reader_fixture
STAMP = "2026-12-02T12:00:00Z"


def fixture_tool(incident_id):
    async def call(name, args):
        if name == "get_incident":
            return {
                "id": incident_id,
                "status": "open",
                "severity": "high",
                "first_seen_at": STAMP,
                "last_seen_at": STAMP,
                "related_alert_count": 1,
            }
        if name == "list_incident_alerts":
            assert args == {"incident_id": incident_id, "limit": 20}
            return {
                "items": [
                    {
                        "alert": {
                            "id": 7,
                            "prediction_id": 8,
                            "status": "open",
                            "severity": "high",
                        },
                        "observed_at": STAMP,
                        "attack_score": 0.8,
                        "correlation_reason": "Untrusted fixture text",
                    }
                ],
                "total": 1,
            }
        if name == "get_alert":
            assert args == {"alert_id": 7}
            return {
                "id": 7,
                "prediction": {
                    "id": 8,
                    "model_name": "Fixture model",
                    "prediction": 1,
                    "attack_score": 0.8,
                    "threshold": 0.5,
                },
            }
        return {"status": "unsupported"}

    return call


def test_graph_report_contains_only_validated_sources():
    events = []
    graph = compile_investigation_graph(fixture_tool(12), events.append)
    result = asyncio.run(
        graph.ainvoke(
            {"investigation_id": 1, "incident_id": 12},
            {"recursion_limit": STEP_LIMIT},
        )
    )
    report = InvestigationReport.model_validate(result["report"])
    assert report.review_priority == "urgent"
    assert report.status == "completed_with_gaps"
    assert report.prediction_sample.id == 8
    assert report.source_references == [
        "urn:cybersentinel:incident:12",
        "urn:cybersentinel:alert:7",
        "urn:cybersentinel:prediction:8",
    ]
    assert all(finding.source_references for finding in report.findings)
    assert "Untrusted fixture text" not in report.model_dump_json()
    assert events == [
        "triage_completed",
        "evidence_collected",
        "correlation_completed",
        "analysis_completed",
    ]


def test_transient_timeout_retries_once_and_routes_to_failure():
    calls = []

    async def call(name, arguments):
        calls.append(name)
        raise TimeoutError

    events = []
    graph = compile_investigation_graph(call, events.append)
    result = asyncio.run(graph.ainvoke({"investigation_id": 1, "incident_id": 2}))
    assert calls == ["get_incident", "get_incident"]
    assert "failure" in result and "report" not in result
    assert events == []


def test_missing_and_malformed_evidence_is_not_reported_as_fact():
    fixture = fixture_tool(12)

    async def call(name, args):
        if name == "list_incident_alerts":
            return {"items": [{"alert": {"id": -1}}], "total": 1}
        return await fixture(name, args)

    graph = compile_investigation_graph(call, lambda _: None)
    state = asyncio.run(graph.ainvoke({"investigation_id": 4, "incident_id": 12}))
    report = InvestigationReport.model_validate(state["report"])
    assert report.alerts == [] and report.findings == []
    assert report.source_references == ["urn:cybersentinel:incident:12"]
    assert "Related alert metadata could not be read." in report.missing_evidence


def seed_incident(engine):
    now = datetime.now(timezone.utc)
    with Session(engine) as db, db.begin():
        row = Incident(
            title="Synthetic investigation fixture",
            status="open",
            severity="high",
            first_seen_at=now,
            last_seen_at=now,
            created_at=now,
            updated_at=now,
            correlation_key="test",
        )
        db.add(row)
        db.flush()
        return row.id


def test_api_permissions_idempotency_and_report(client_and_engine, monkeypatch):
    client, engine = client_and_engine
    incident_id = seed_incident(engine)
    path = f"/api/v1/incidents/{incident_id}"
    key = str(uuid4())
    monkeypatch.setenv("INVESTIGATION_ADMIN_TOKEN", "")
    assert client.get(f"{path}/investigations").status_code == 503
    token = "a" * 64
    monkeypatch.setenv("INVESTIGATION_ADMIN_TOKEN", token)
    assert client.get(f"{path}/investigations").status_code == 401
    assert (
        client.post(f"{path}/investigate", headers={"Idempotency-Key": key}).status_code
        == 401
    )
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": key}
    assert (
        client.post(
            f"{path}/investigate", headers={**headers, "Idempotency-Key": "bad"}
        ).status_code
        == 422
    )

    async def execute(run_id, incident_id, on_stage):
        graph = compile_investigation_graph(fixture_tool(incident_id), on_stage)
        return await graph.ainvoke(
            {"investigation_id": run_id, "incident_id": incident_id}
        )

    monkeypatch.setattr(investigation_service, "execute", execute)
    started = client.post(f"{path}/investigate", headers=headers)
    assert started.status_code == 201
    assert started.headers["Cache-Control"] == "no-store"
    payload = started.json()
    run_id = payload["id"]
    assert payload["status"] == "completed_with_gaps"
    assert payload["events"][0]["kind"] == "investigation_started"
    assert payload["events"][-1]["kind"] == "report_generated"
    assert len(payload["events"]) == 6
    replay = client.post(f"{path}/investigate", headers=headers)
    assert replay.status_code == 200 and replay.json()["id"] == run_id
    assert client.get(f"/api/v1/investigations/{run_id}").status_code == 401
    assert (
        client.get(f"/api/v1/investigations/{run_id}", headers=headers).json()
        == payload
    )
    assert (
        client.get(f"/api/v1/investigations/{run_id}/report", headers=headers).json()
        == payload["report"]
    )
    assert client.get(f"{path}/investigations", headers=headers).json()["total"] == 1
    with Session(engine) as db:
        assert db.get(Investigation, run_id).status == "completed_with_gaps"


def test_running_conflict_stale_recovery_and_sanitized_failure(
    client_and_engine, monkeypatch
):
    client, engine = client_and_engine
    incident_id = seed_incident(engine)
    path = f"/api/v1/incidents/{incident_id}/investigate"
    token = "b" * 64
    monkeypatch.setenv("INVESTIGATION_ADMIN_TOKEN", token)
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": str(uuid4())}
    now = datetime.now(timezone.utc)
    with Session(engine) as db, db.begin():
        stale = Investigation(
            incident_id=incident_id,
            request_key=str(uuid4()),
            status="running",
            started_at=now,
            events=[],
        )
        db.add(stale)
        db.flush()
        stale_id = stale.id
    assert client.post(path, headers=headers).status_code == 409
    with Session(engine) as db, db.begin():
        db.get(Investigation, stale_id).started_at = now - timedelta(minutes=3)

    async def fail(*args):
        raise RuntimeError("private internal error")

    monkeypatch.setattr(investigation_service, "execute", fail)
    failed = client.post(path, headers=headers)
    assert failed.status_code == 201
    assert failed.json()["status"] == "failed"
    assert "private internal" not in failed.text
    assert (
        client.get(
            f"/api/v1/investigations/{failed.json()['id']}/report", headers=headers
        ).status_code
        == 409
    )
    with Session(engine) as db:
        stale = db.scalar(select(Investigation).where(Investigation.id == stale_id))
        assert (
            stale.status == "failed"
            and stale.events[-1]["kind"] == "investigation_failed"
        )


def test_postgres_investigation_reads_real_mcp(
    client_and_engine, postgres_reader, monkeypatch
):
    client, _ = client_and_engine
    engine, reader = postgres_reader
    incident_id = seed_incident(engine)
    with Session(engine) as db, db.begin():
        row = Prediction(
            model_name="Synthetic fixture", prediction=1, attack_score=0.97
        )
        db.add(row)
        db.flush()
        alert = SecurityAlert(prediction_id=row.id, severity="high")
        db.add(alert)
        db.flush()
        alert_id = alert.id
        db.add(
            IncidentAlert(
                incident_id=incident_id,
                alert_id=alert_id,
                correlation_reason="Test fixture match",
                observed_at=datetime.now(timezone.utc),
                created_at=datetime.now(timezone.utc),
            )
        )
        now = datetime.now(timezone.utc)
        indicator = "1.0.0.1"
        observation = ThreatIntelObservation(
            provider="greynoise",
            indicator=ThreatIndicator(value=indicator, kind="ipv4", created_at=now),
            status="no_record",
            started_at=now,
            observed_at=now,
            expires_at=now + timedelta(minutes=15),
            signals={},
        )
        db.add(observation)
        db.flush()
        intel_source = f"urn:cybersentinel:threat-intel:{observation.id}"
        db.add(ThreatIntelLink(observation_id=observation.id, alert_id=alert_id))
    monkeypatch.setenv(
        "SECURITY_MCP_DATABASE_URL", reader.render_as_string(hide_password=False)
    )
    monkeypatch.setenv("SECURITY_MCP_SCOPES", "threat_intelligence")
    token = "c" * 64
    monkeypatch.setenv("INVESTIGATION_ADMIN_TOKEN", token)
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": str(uuid4())}
    response = client.post(
        f"/api/v1/incidents/{incident_id}/investigate", headers=headers
    )
    assert response.status_code == 201
    payload = response.json()
    assert payload["status"] == "completed_with_gaps"
    assert payload["report"]["alerts"][0]["alert"]["id"] == alert_id
    assert payload["report"]["prediction_sample"]["model_name"] == "Synthetic fixture"
    assert intel_source in payload["report"]["source_references"]
    finding = next(
        finding
        for finding in payload["report"]["findings"]
        if intel_source in finding["source_references"]
    )
    assert (
        "GreyNoise Community lookup returned no matching record" in finding["statement"]
    )
    assert indicator not in response.text
    assert (
        f"urn:cybersentinel:alert:{alert_id}" in payload["report"]["source_references"]
    )
    assert payload["events"][-1]["kind"] == "report_generated"
    with Session(engine) as db:
        assert db.get(SecurityAlert, alert_id).status == "open"
        assert db.get(Incident, incident_id).status == "open"


def test_unavailable_reputation_does_not_abort_the_graph():
    call = fixture_tool(12)

    async def without_reputation(name, arguments):
        if name == "get_incident_threat_intelligence":
            assert arguments == {"incident_id": 12, "limit": 10}
            return {"status": "unavailable"}
        return await call(name, arguments)

    graph = compile_investigation_graph(
        without_reputation, lambda _: None, review_reputation=True
    )
    result = asyncio.run(graph.ainvoke({"investigation_id": 1, "incident_id": 12}))
    assert "report" in result
    assert (
        "Associated reputation observations are unavailable."
        in result["report"]["missing_evidence"]
    )
