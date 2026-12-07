import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.capture.worker import Flows
from backend.app.database.models import MonitoringSession, Prediction, SecurityAlert
from backend.app.main import app
from backend.app.services.monitoring import Settings
from backend.app.services.pcap_extraction import NANOSECONDS, read_pcap
from backend.tests.test_prediction_alerts import client_and_engine as prediction_fixture

client_and_engine = prediction_fixture
TOKEN = "T" * 64
BASE = "/api/v1/monitoring"


def reference_packets():
    raw = (
        Path(__file__)
        .with_name("fixtures")
        .joinpath("pcap/reference.pcap")
        .read_bytes()
    )
    return list(read_pcap(memoryview(raw), "<", 1000))


def test_recorded_flow_matches_capture_reference():
    flows = Flows(30, 120)
    for tick, (stamp, frame, size) in enumerate(reference_packets()):
        flows.observe(frame, size, stamp, tick, 1)
    [result] = flows.recent
    assert (
        result["duration_us"],
        result["forward_packets"],
        result["reverse_packets"],
    ) == (349, 1, 1)
    assert (result["forward_wire_bytes"], result["reverse_wire_bytes"]) == (74, 60)
    assert result["termination"] == "tcp_reset"
    assert not {"source", "destination", "payload"} & result.keys()


def test_expiration_and_bounded_flow_table():
    flows = Flows(2, 5, capacity=1)
    (stamp, frame, size), second = reference_packets()
    flows.observe(frame, size, stamp, 0, 1)
    # Independent, unmodified frames from the reference in separate timestamp windows.
    flows.expire(2 * NANOSECONDS)
    assert flows.completed == 1 and flows.incomplete == 1
    assert flows.recent[0]["termination"] == "idle_timeout"
    flows.observe(frame, size, stamp, 3 * NANOSECONDS, 1)
    flows.expire(8 * NANOSECONDS)
    assert flows.recent[-1]["termination"] == "active_timeout"
    assert len(flows.active) == 0
    blocked = Flows(2, 5, capacity=0)
    blocked.observe(second[1], second[2], second[0], 0, 1)
    assert blocked.capacity_drops == 1 and not blocked.active


@pytest.fixture
def monitoring(client_and_engine, monkeypatch):
    _, engine = client_and_engine
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("LIVE_CAPTURE_TOKEN", TOKEN)
    monkeypatch.setattr(
        app.state.monitoring, "settings", Settings(interfaces=("demo0", "absent"))
    )
    monkeypatch.setattr(
        "backend.app.services.monitoring.socket.if_nameindex",
        lambda: [(1, "demo0"), (2, "secret0")],
    )

    def client(*, address="127.0.0.1", token=TOKEN):
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(address, 12345)),
            base_url="http://test",
            headers={"Authorization": f"Bearer {token}"},
        )

    return client, engine


def fixture_worker(monkeypatch, tmp_path, messages):
    """Use a deterministic subprocess in the test harness only."""
    file = tmp_path / "worker_fixture.py"
    file.write_text(
        "import sys\n"
        + f"messages = {messages!r}\n"
        + "print(messages[0], flush=True)\n"
        + "if len(messages) > 1:\n"
        + "    sys.stdin.read()\n"
        + "    print(messages[1], flush=True)\n"
    )
    spawn = asyncio.create_subprocess_exec

    async def run_fixture(*_args, **kwargs):
        return await spawn(sys.executable, "-B", str(file), **kwargs)

    monkeypatch.setattr(
        "backend.app.services.monitoring.asyncio.create_subprocess_exec", run_fixture
    )


async def await_state(client, expected):
    for _ in range(100):
        response = await client.get(f"{BASE}/status")
        view = response.json()["session"]
        if view and view["status"] == expected:
            return view
        await asyncio.sleep(0.02)
    pytest.fail(f"Worker did not reach {expected}")


def test_operator_access_and_allowlist(monitoring):
    client, _ = monitoring

    async def run():
        async with (
            client(token="wrong") as unauthorized,
            client(address="192.0.2.5") as remote,
            client() as local,
        ):
            assert (await unauthorized.get(f"{BASE}/interfaces")).status_code == 401
            assert (await remote.get(f"{BASE}/interfaces")).status_code == 403
            data = (await local.get(f"{BASE}/interfaces")).json()
            assert data["interfaces"] == ["demo0"]
            for interface in ("secret0", "absent", "any"):
                assert (
                    await local.post(f"{BASE}/start", json={"interface": interface})
                ).status_code == 403

    asyncio.run(run())


def test_start_stop_and_preserve_only_diagnostics(monitoring, monkeypatch, tmp_path):
    client, engine = monitoring
    recorded = Flows(30, 120)
    for tick, (stamp, frame, size) in enumerate(reference_packets()):
        recorded.observe(frame, size, stamp, tick, 1)
    stats = {
        "packets_observed": recorded.packets,
        "flows_extracted": recorded.completed,
        "flows": list(recorded.recent),
    }
    fixture_worker(
        monkeypatch,
        tmp_path,
        [
            json.dumps({"status": status, "stats": stats})
            for status in ("running", "stopped")
        ],
    )
    with Session(engine) as db:
        before = [
            db.scalar(select(func.count()).select_from(model))
            for model in (Prediction, SecurityAlert)
        ]

    async def run():
        async with client() as connection:
            start = await connection.post(f"{BASE}/start", json={"interface": "demo0"})
            assert start.status_code == 202
            session_id = start.json()["id"]
            assert (
                await connection.post(f"{BASE}/start", json={"interface": "demo0"})
            ).json()["id"] == session_id
            running = await await_state(connection, "running")
            assert (
                running["stats"]["packets_observed"] == 2
                and running["flows_analyzed"] == 0
            )
            assert (await connection.get(f"{BASE}/status")).json()["inference"][
                "status"
            ] == "incompatible"
            assert (
                await connection.get(f"{BASE}/events?session_id={session_id}")
            ).json()["total"] == 1
            # The durable record is scoped to the operator credential used to create it.
            monkeypatch.setenv("LIVE_CAPTURE_TOKEN", "R" * 64)
            async with client(token="R" * 64) as other:
                assert (
                    await other.get(f"{BASE}/sessions/{session_id}")
                ).status_code == 404
                assert (
                    await other.post(f"{BASE}/stop", json={"session_id": session_id})
                ).status_code == 404
            monkeypatch.setenv("LIVE_CAPTURE_TOKEN", TOKEN)
            assert (
                await connection.post(f"{BASE}/stop", json={"session_id": session_id})
            ).status_code == 202
            stopped = await await_state(connection, "stopped")
            assert stopped["stopped_at"] and stopped["activity"]
            assert (await connection.get(f"{BASE}/sessions?limit=1")).json()["items"][
                0
            ]["id"] == session_id
        await app.state.monitoring.shutdown()

    asyncio.run(run())
    with Session(engine) as db:
        assert (
            db.scalar(
                select(MonitoringSession.id).order_by(MonitoringSession.id.desc())
            )
            is not None
        )
        assert before == [
            db.scalar(select(func.count()).select_from(model))
            for model in (Prediction, SecurityAlert)
        ]


def test_worker_permission_failure_is_visible(monitoring, monkeypatch, tmp_path):
    client, _ = monitoring
    fixture_worker(
        monkeypatch,
        tmp_path,
        ['{"status":"failed","reason":"capture_permission_denied"}'],
    )

    async def run():
        async with client() as connection:
            assert (
                await connection.post(f"{BASE}/start", json={"interface": "demo0"})
            ).status_code == 202
            view = await await_state(connection, "failed")
            assert view["reason"] == "capture_permission_denied"
            assert view["stats"]["packets_observed"] == 0
        await app.state.monitoring.shutdown()

    asyncio.run(run())
