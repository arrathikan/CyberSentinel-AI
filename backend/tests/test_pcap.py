import asyncio
import csv
import io
import struct
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.api.pcap import MANIFEST, PcapLimits
from backend.app.database.models import PcapAnalysis, Prediction, SecurityAlert
from backend.app.main import app
from backend.app.services.pcap_extraction import (
    ACTIVE_SECONDS,
    IDLE_SECONDS,
    inspect_capture,
)
from backend.tests.test_prediction_alerts import client_and_engine as prediction_fixture

client_and_engine = prediction_fixture

FIXTURES = Path(__file__).parent / "fixtures" / "pcap"
TOKEN = "p" * 64
BASE = "/api/v1/traffic/pcap"


def file_bytes(extension=".pcap"):
    return (FIXTURES / f"reference{extension}").read_bytes()


@pytest.fixture
def pcap_api(client_and_engine, monkeypatch):
    _, engine = client_and_engine
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("PCAP_ANALYSIS_TOKEN", TOKEN)

    def forbid_prediction(*args, **kwargs):
        pytest.fail("PCAP diagnostics must not invoke the predictor")

    for method in ("predict", "predict_many"):
        monkeypatch.setattr(
            app.state.predictor, method, forbid_prediction, raising=False
        )

    def call(method, path, token=TOKEN, remote=False, **kwargs):
        headers = kwargs.pop("headers", {})
        if token:
            headers["Authorization"] = f"Bearer {token}"

        async def send():
            transport = httpx.ASGITransport(
                app=app, client=("192.0.2.1" if remote else "127.0.0.1", 1234)
            )
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as client:
                return await client.request(
                    method, f"{BASE}{path}", headers=headers, **kwargs
                )

        return asyncio.run(send())

    return call, engine


def upload(call, raw, name="reference.pcap", key=None, **kwargs):
    return call(
        "POST",
        "/upload",
        files={"file": (name, raw, "application/octet-stream")},
        headers={"Idempotency-Key": key or str(uuid4())},
        **kwargs,
    )


@pytest.mark.parametrize("extension", [".pcap", ".pcapng"])
def test_grouping_and_units_against_reference_capture(extension):
    report = inspect_capture(file_bytes(extension), extension, 10, 10)
    assert report["packets"]["total_packets"] == 2
    (flow,) = report["flows"]
    assert flow["started_at"] == "2022-09-22T00:45:54.585086+00:00"
    assert flow["ended_at"] == "2022-09-22T00:45:54.585435+00:00"
    assert flow["duration_us"] == 349
    assert (flow["source_port"], flow["destination_port"]) == (45264, 20000)
    assert (flow["forward_packets"], flow["reverse_packets"]) == (1, 1)
    assert (flow["forward_wire_bytes"], flow["reverse_wire_bytes"]) == (74, 60)
    assert flow["close_reason"] == "tcp_reset"
    assert flow["incomplete"] is False


@pytest.mark.parametrize(
    ("seconds", "reason"),
    [
        (IDLE_SECONDS, "idle_timeout"),
        (ACTIVE_SECONDS, "active_timeout"),
    ],
)
def test_timeout_splits_original_frames_at_timestamp_boundary(seconds, reason):
    raw = bytearray(file_bytes())
    first_time, _, first_length = struct.unpack_from("<III", raw, 24)
    second_offset = 24 + 16 + first_length
    struct.pack_into("<II", raw, second_offset, first_time + seconds, 585086)
    first, second = inspect_capture(bytes(raw), ".pcap", 2, 2)["flows"]
    assert (
        first["close_reason"],
        first["forward_packets"],
        first["reverse_packets"],
    ) == (reason, 1, 0)
    assert first["incomplete"] and second["incomplete"]
    assert (second["source_port"], second["destination_port"]) == (20000, 45264)


@pytest.mark.parametrize("extension", [".pcap", ".pcapng"])
def test_capture_persists_only_diagnostics(pcap_api, extension):
    call, engine = pcap_api
    with Session(engine) as db:
        counts = tuple(
            db.scalar(select(func.count()).select_from(table))
            for table in (Prediction, SecurityAlert)
        )
    key = str(uuid4())
    res = upload(
        call, file_bytes(extension), name=f"../../=reference{extension}", key=key
    )
    assert res.status_code == 201, res.text
    summary = res.json()
    assert summary["original_filename"] == f"reference{extension}"
    assert summary["capture_format"] == extension[1:]
    assert summary["status"] == "incompatible"
    assert summary["extracted_flows"] == 1
    assert summary["incomplete_flows"] == summary["analyzed_flows"] == 0
    assert summary["attack_predictions"] == summary["benign_predictions"] == 0
    assert summary["compatibility"]["required_features"] == app.state.predictor.features
    assert (
        summary["compatibility"]["model_artifact_sha256"]
        == app.state.predictor.artifact_sha256
    )
    assert (
        not MANIFEST["approved_model_artifacts"]
        and not MANIFEST["approved_model_features"]
    )
    job = f"/{summary['id']}"
    assert call("GET", job).json() == summary
    flows = call("GET", f"{job}/flows", params={"protocol": "tcp", "limit": 1}).json()
    (flow,) = flows["items"]
    assert len(flow["source"]) == len(flow["destination"]) == 16
    assert flow["source"] != flow["destination"]
    assert call("GET", f"{job}/flows", params={"protocol": "udp"}).json()["total"] == 0
    assert call("GET", f"{job}/flows", params={"offset": 1}).json()["items"] == []
    assert call("GET", f"{job}/results").json()["items"] == []
    export = call("GET", f"{job}/export")
    assert export.headers["cache-control"] == "no-store"
    (row,) = list(csv.DictReader(io.StringIO(export.text)))
    assert row["duration_us"] == "349"
    assert row["source"] == flow["source"]
    assert "filename" not in row and "prediction" not in row
    replay = upload(call, file_bytes(extension), name=f"other{extension}", key=key)
    assert replay.status_code == 200 and replay.json() == summary
    other_extension = ".pcapng" if extension == ".pcap" else ".pcap"
    assert (
        upload(
            call, file_bytes(extension), name=f"other{other_extension}", key=key
        ).status_code
        == 409
    )
    assert (
        upload(call, b"different", name=f"other{extension}", key=key).status_code == 409
    )
    with Session(engine) as db:
        assert db.get(PcapAnalysis, summary["id"]) is not None
        assert counts == tuple(
            db.scalar(select(func.count()).select_from(table))
            for table in (Prediction, SecurityAlert)
        )


@pytest.mark.parametrize(
    ("raw", "name", "status", "code"),
    [
        (b"", "empty.pcap", 422, "empty_capture"),
        (file_bytes()[:24], "empty.pcap", 422, "empty_capture"),
        (b"nonsense", "invalid.pcap", 415, "unsupported_capture"),
        (file_bytes(), "bad.csv", 415, "invalid_upload"),
        (file_bytes(), "bad.pcapng", 415, "unsupported_capture"),
        (file_bytes()[:-1], "truncated.pcap", 422, "invalid_capture"),
        (file_bytes(".pcapng")[:-1], "truncated.pcapng", 422, "invalid_capture"),
        (file_bytes() + bytes(300), "large.pcap", 413, "invalid_upload"),
        (
            file_bytes()[:20] + struct.pack("<I", 101) + file_bytes()[24:],
            "raw-ip.pcap",
            415,
            "unsupported_capture",
        ),
    ],
)
def test_rejected_captures(pcap_api, monkeypatch, raw, name, status, code):
    call, _ = pcap_api
    monkeypatch.setattr(app.state, "pcap_limits", PcapLimits(max_bytes=256))
    result = upload(call, raw, name)
    assert result.status_code == status, result.text
    assert result.json()["detail"]["code"] == code


def test_authorization_and_packet_limit(pcap_api, monkeypatch):
    call, _ = pcap_api
    assert call("GET", "/capabilities", token=None).status_code == 401
    assert call("GET", "/1/flows", remote=True).status_code == 403
    assert call("GET", "/1/export", token=None).status_code == 401
    monkeypatch.setattr(app.state, "pcap_limits", PcapLimits(max_packets=1))
    assert upload(call, file_bytes()).json()["detail"]["code"] == "packet_limit"
    monkeypatch.delenv("PCAP_ANALYSIS_TOKEN")
    assert call("GET", "/capabilities").status_code == 503


def test_worker_deadline_cleans_private_workspace(pcap_api, monkeypatch):
    from subprocess import TimeoutExpired

    call, _ = pcap_api
    workspaces = []

    def overrun(args, **kwargs):
        workspaces.append(Path(kwargs["cwd"]))
        assert workspaces[0].is_dir()
        assert set(kwargs["env"]) == {"TMPDIR"}
        raise TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr("backend.app.api.pcap.subprocess.run", overrun)
    response = upload(call, file_bytes())
    assert response.status_code == 408
    assert response.json()["detail"]["code"] == "parser_timeout"
    assert len(workspaces) == 1 and not workspaces[0].exists()


def test_storage_capacity_preserves_existing_replays(pcap_api, monkeypatch):
    call, engine = pcap_api
    key = str(uuid4())
    saved = upload(call, file_bytes(), key=key)
    assert saved.status_code == 201
    with Session(engine) as db:
        maximum = db.scalar(select(func.count()).select_from(PcapAnalysis))
    monkeypatch.setattr(
        app.state, "pcap_limits", PcapLimits(max_saved_analyses=maximum)
    )
    assert upload(call, file_bytes(), key=key).status_code == 200
    rejected = upload(call, file_bytes())
    assert rejected.status_code == 409
    assert rejected.json()["detail"]["code"] == "analysis_capacity"
