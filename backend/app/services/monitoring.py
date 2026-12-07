"""Run one capture worker and persist its bounded diagnostic snapshots."""

import asyncio
import logging
import os
import re
import socket
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from starlette.concurrency import run_in_threadpool

from backend.app.api.records import UtcDatetime
from backend.app.database.models import MonitoringSession

ROOT = Path(__file__).resolve().parents[3]
EXTRACTOR_VERSION = "live-diagnostics-1.0.0"
LEASE_SECONDS = 20
ACTIVE_STATUSES = {"starting", "running", "stopping"}
FAILURES = {
    "capture_permission_denied",
    "interface_unavailable",
    "invalid_capture_filter",
    "collector_unavailable",
    "capture_disconnected",
    "unsupported_link_type",
    "capture_configuration_failed",
    "worker_timeout",
    "worker_failed",
}
TOKEN = re.compile(r"[A-Za-z0-9_-]{32,128}")
INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}")
logger = logging.getLogger(__name__)


class Settings(BaseModel):
    interfaces: tuple[str, ...] = ()
    expression: str = Field(default="tcp or udp", min_length=1, max_length=256)
    idle: int = Field(default=30, ge=1, le=120)
    active: int = Field(default=120, ge=1, le=900)
    duration: int = Field(default=300, ge=5, le=900)
    batch: int = Field(default=128, ge=1, le=256)
    retention_hours: int = Field(default=168, ge=1, le=720)

    @classmethod
    def from_environment(cls):
        options = {
            key: os.environ[f"LIVE_CAPTURE_{key.upper()}"]
            for key in cls.model_fields
            if f"LIVE_CAPTURE_{key.upper()}" in os.environ
        }
        options["interfaces"] = tuple(
            dict.fromkeys(
                item.strip()
                for item in options.get("interfaces", "").split(",")
                if item.strip()
            )
        )
        value = cls.model_validate(options)
        if (
            len(value.interfaces) > 16
            or any(
                not INTERFACE.fullmatch(name) or name == "any"
                for name in value.interfaces
            )
            or "\0" in value.expression
            or value.active < value.idle
        ):
            raise ValueError("Invalid live capture setting")
        return value

    def authorized_available_interfaces(self):
        try:
            return sorted(
                set(self.interfaces) & {name for _, name in socket.if_nameindex()}
            )
        except (OSError, AttributeError):
            return []

    def configured(self):
        return (
            bool(self.interfaces)
            and os.getenv("APP_ENV") == "development"
            and TOKEN.fullmatch(os.getenv("LIVE_CAPTURE_TOKEN", "")) is not None
            and (sys.platform == "darwin" or sys.platform.startswith("linux"))
        )


class FlowEvent(BaseModel):
    id: int
    protocol: Literal["tcp", "udp"]
    started_at: UtcDatetime
    ended_at: UtcDatetime
    duration_us: int
    forward_packets: int
    reverse_packets: int
    forward_wire_bytes: int
    reverse_wire_bytes: int
    termination: Literal[
        "tcp_reset", "tcp_fin", "active_timeout", "idle_timeout", "capture_end"
    ]
    incomplete: bool


class Stats(BaseModel):
    packets_observed: int = 0
    flows_extracted: int = 0
    active_flows: int = 0
    incomplete_flows: int = 0
    unsupported_packets: int = 0
    processing_errors: int = 0
    flow_capacity_drops: int = 0
    snapshot_truncations: int = 0
    kernel_drops: int | None = None
    flows: list[FlowEvent] = Field(default_factory=list, max_length=20)


class Activity(BaseModel):
    recorded_at: UtcDatetime
    packets: int
    flows: int


class SessionView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    interface: str
    started_at: UtcDatetime
    updated_at: UtcDatetime
    stopped_at: UtcDatetime | None
    status: Literal["starting", "running", "stopping", "stopped", "failed"]
    reason: str | None
    link_type: str | None
    model: str
    model_version: str | None
    model_sha256: str
    extractor_version: str
    stats: Stats
    activity: list[Activity]
    flows_analyzed: Literal[0] = 0
    suspicious_predictions: Literal[0] = 0
    benign_predictions: Literal[0] = 0
    inference_latency_ms: None = None


class WorkerMessage(BaseModel):
    status: Literal["running", "stopped", "failed"]
    stats: Stats | None = None
    link: Literal["loopback", "ethernet"] | None = None
    reason: str | None = None


def maintain_history(db, settings, now, *, prune=False):
    db.execute(
        update(MonitoringSession)
        .where(
            MonitoringSession.active_slot == 1,
            MonitoringSession.updated_at < now - timedelta(seconds=LEASE_SECONDS),
        )
        .values(
            active_slot=None,
            status="failed",
            reason="worker_lease_expired",
            stopped_at=now,
        )
    )
    if prune:
        terminal = MonitoringSession.active_slot.is_(None)
        cutoff = now - timedelta(hours=settings.retention_hours)
        kept = (
            select(MonitoringSession.id)
            .where(terminal)
            .order_by(MonitoringSession.id.desc())
            .limit(199)
        )
        db.execute(
            delete(MonitoringSession).where(
                terminal,
                (MonitoringSession.started_at < cutoff)
                | MonitoringSession.id.not_in(kept),
            ),
            execution_options={"synchronize_session": False},
        )


def persist(factory, session_id, message):
    now = datetime.now(UTC)
    with factory.begin() as db:
        row = db.scalar(
            select(MonitoringSession)
            .where(
                MonitoringSession.id == session_id, MonitoringSession.active_slot == 1
            )
            .with_for_update()
        )
        if row is None:
            return False
        row.updated_at = now
        if message.stats is not None:
            old = row.stats
            row.stats = message.stats.model_dump(mode="json")
            row.activity = [
                *row.activity[-59:],
                Activity(
                    recorded_at=now,
                    packets=max(
                        0,
                        message.stats.packets_observed - old.get("packets_observed", 0),
                    ),
                    flows=max(
                        0, message.stats.flows_extracted - old.get("flows_extracted", 0)
                    ),
                ).model_dump(mode="json"),
            ]
        if message.link:
            row.link_type = message.link
        if message.status != "running":
            row.active_slot = None
            row.status = message.status
            row.stopped_at = now
            if message.status == "failed":
                row.reason = (
                    message.reason if message.reason in FAILURES else "worker_failed"
                )
            return False
        if row.status == "stopping":
            return False
        row.status = "running"
        return True


class Supervisor:
    def __init__(self, settings):
        self.settings = settings
        self.lock = asyncio.Lock()
        self.job = None
        self.process = None
        self.session_id = None
        self.stop_requested = False

    def start(self, session_id, bind, interface):
        self.session_id = session_id
        self.stop_requested = False
        self.job = asyncio.create_task(
            self._run(session_id, sessionmaker(bind=bind), interface)
        )

    def signal_stop(self, session_id):
        if self.session_id == session_id:
            self.stop_requested = True
            if self.process is not None:
                self.process.stdin.close()

    async def shutdown(self):
        self.signal_stop(self.session_id)
        if self.job is not None:
            await self.job

    async def _run(self, session_id, factory, interface):
        process = None
        failure = "worker_failed"
        try:
            settings = self.settings
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-E",
                "-s",
                "-B",
                "-m",
                "backend.app.capture.worker",
                interface,
                settings.expression,
                str(settings.idle),
                str(settings.active),
                str(settings.duration),
                str(settings.batch),
                cwd=ROOT,
                env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                limit=32768,
            )
            self.process = process
            if self.stop_requested:
                process.stdin.close()
            while line := await asyncio.wait_for(process.stdout.readline(), timeout=7):
                message = WorkerMessage.model_validate_json(line)
                keep_running = await run_in_threadpool(
                    persist, factory, session_id, message
                )
                if message.status != "running":
                    failure = None
                    break
                if not keep_running:
                    process.stdin.close()
        except TimeoutError:
            failure = "worker_timeout"
        except (OSError, ValueError, RuntimeError, SQLAlchemyError):
            logger.warning(
                "Capture worker communication or persistence failed for session %d",
                session_id,
            )
        finally:
            try:
                if process is not None:
                    process.stdin.close()
                    try:
                        await asyncio.wait_for(process.wait(), timeout=2)
                    except TimeoutError:
                        if process.returncode is None:
                            process.kill()
                        await process.wait()
                if failure:
                    await run_in_threadpool(
                        persist,
                        factory,
                        session_id,
                        WorkerMessage(status="failed", reason=failure),
                    )
            except (OSError, ValueError, RuntimeError, SQLAlchemyError):
                logger.warning(
                    "Capture worker cleanup failed for session %d", session_id
                )
            self.process = None
            self.session_id = None
