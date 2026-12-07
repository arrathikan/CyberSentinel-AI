"""Deterministic, read-only investigation stages with evidence provenance."""

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import AwareDatetime, BaseModel, Field, FiniteFloat, ValidationError

from backend.app.api.records import Severity, Status
from backend.app.mcp_client.security_client import SecurityClientError
from backend.app.threat_intelligence.schemas import IncidentReputation
from backend.app.threat_intelligence.service import reputation_statement

Tool = Callable[[str, dict], Awaitable[dict]]
Stage = Callable[[str], None]
MAX_ALERTS = 20
STEP_LIMIT = 8


class IncidentEvidence(BaseModel):
    id: int = Field(gt=0)
    status: Status
    severity: Severity
    first_seen_at: AwareDatetime
    last_seen_at: AwareDatetime
    related_alert_count: int = Field(ge=0)


class AlertEvidence(BaseModel):
    id: int = Field(gt=0)
    prediction_id: int = Field(gt=0)
    status: Status
    severity: Severity


class AlertObservation(BaseModel):
    alert: AlertEvidence
    observed_at: AwareDatetime
    attack_score: FiniteFloat = Field(ge=0, le=1)


class PredictionEvidence(BaseModel):
    id: int = Field(gt=0)
    model_name: str = Field(max_length=100)
    prediction: Literal[0, 1]
    attack_score: FiniteFloat = Field(ge=0, le=1)
    threshold: FiniteFloat = Field(ge=0, le=1)


class RelatedAlerts(BaseModel):
    items: list[AlertObservation] = Field(max_length=MAX_ALERTS)
    total: int = Field(ge=0)


class Finding(BaseModel):
    statement: str
    source_references: list[str]


class InvestigationReport(BaseModel):
    investigation_id: int
    incident: IncidentEvidence
    review_priority: Literal["urgent", "standard"]
    alerts: list[AlertObservation]
    prediction_sample: PredictionEvidence | None
    findings: list[Finding]
    hypotheses: list[str]
    missing_evidence: list[str]
    confidence_limitations: list[str]
    analyst_actions: list[str]
    source_references: list[str]
    status: Literal["completed_with_gaps", "completed"]
    generated_at: AwareDatetime


class InvestigationState(TypedDict, total=False):
    investigation_id: int
    incident_id: int
    incident: dict
    alerts: list[dict]
    missing: list[str]
    prediction_sample: dict | None
    findings: list[dict]
    reputation_findings: list[dict]
    failure: str
    report: dict


def reference(kind: str, record_id: int) -> str:
    return f"urn:cybersentinel:{kind}:{record_id}"


async def read_tool(call: Tool, name: str, arguments: dict) -> dict:
    # Retry transient read failures once. Unsupported and forbidden capabilities are final.
    for _ in range(2):
        try:
            async with asyncio.timeout(4):
                result = await call(name, arguments)
            if result.get("status") not in {"timeout", "unavailable"}:
                return result
        except (TimeoutError, SecurityClientError):
            pass
    return {"status": "unavailable"}


def compile_investigation_graph(
    call: Tool, record_stage: Stage, *, review_reputation: bool = False
):
    async def triage(state: InvestigationState):
        data = await read_tool(
            call, "get_incident", {"incident_id": state["incident_id"]}
        )
        try:
            incident = IncidentEvidence.model_validate(data)
            if incident.id != state["incident_id"]:
                raise ValueError
        except (ValidationError, ValueError):
            return {"failure": "The incident could not be verified through MCP."}
        record_stage("triage_completed")
        return {"incident": incident.model_dump(mode="json")}

    async def collect(state: InvestigationState):
        incident_id = state["incident_id"]
        data = await read_tool(
            call,
            "list_incident_alerts",
            {"incident_id": incident_id, "limit": MAX_ALERTS},
        )
        missing = list(state.get("missing", []))
        try:
            members = RelatedAlerts.model_validate(data)
            alerts = [member.model_dump(mode="json") for member in members.items]
            if members.total > len(alerts):
                missing.append(
                    f"Alert review was limited to {MAX_ALERTS} stored memberships."
                )
        except ValidationError:
            alerts = []
            missing.append("Related alert metadata could not be read.")
        probes = [
            (
                "get_incident_timeline",
                {"incident_id": incident_id},
                "External investigation timeline",
            ),
            (
                "get_incident_evidence",
                {"incident_id": incident_id},
                "Investigation evidence storage",
            ),
            ("get_recent_logs", {}, "Authorized live network logs"),
        ]
        if alerts:
            first = alerts[0]["alert"]
            probes.append(
                ("get_alert", {"alert_id": first["id"]}, "Representative prediction")
            )
        responses = await asyncio.gather(
            *(read_tool(call, name, args) for name, args, _ in probes)
        )
        prediction_sample = None
        for (name, _, label), response in zip(probes, responses, strict=True):
            if name != "get_alert":
                reason = (
                    "unsupported"
                    if response.get("status") == "unsupported"
                    else "unavailable"
                )
                missing.append(f"{label} is {reason} for this workflow.")
                continue
            try:
                sample = PredictionEvidence.model_validate(response.get("prediction"))
                if (
                    response.get("id") != first["id"]
                    or sample.id != first["prediction_id"]
                ):
                    raise ValueError
                prediction_sample = sample.model_dump(mode="json")
            except (ValidationError, ValueError):
                missing.append(
                    "Representative prediction metadata could not be verified."
                )
        if not state.get("reputation_findings"):
            missing.append("Associated reputation observations are unavailable.")
        missing.extend(
            [
                "Stored SHAP explanations are unavailable.",
            ]
        )
        record_stage("evidence_collected")
        return {
            "alerts": alerts,
            "missing": missing,
            "prediction_sample": prediction_sample,
        }

    async def enrich(state: InvestigationState):
        incident_id = state["incident_id"]
        try:
            async with asyncio.timeout(3):
                data = await call(
                    "get_incident_threat_intelligence",
                    {"incident_id": incident_id, "limit": 10},
                )
            reputation = IncidentReputation.model_validate(data)
            if reputation.incident_id != incident_id or len(reputation.items) > 10:
                raise ValueError
        except (TimeoutError, SecurityClientError, ValidationError, ValueError):
            return {"reputation_findings": []}
        return {
            "reputation_findings": [
                Finding(
                    statement=reputation_statement(row),
                    source_references=[reference("threat-intel", row.id)],
                ).model_dump()
                for row in reputation.items
            ]
        }

    async def correlate(state: InvestigationState):
        incident_id = state["incident_id"]
        alerts = state["alerts"]
        findings = list(state.get("reputation_findings", []))
        if alerts:
            findings.append(
                Finding(
                    statement=f"The stored incident associates {len(alerts)} reviewed alerts.",
                    source_references=[
                        reference("incident", incident_id),
                        *(reference("alert", item["alert"]["id"]) for item in alerts),
                    ],
                ).model_dump()
            )
        record_stage("correlation_completed")
        return {"findings": findings}

    async def analyze(state: InvestigationState):
        findings = list(state["findings"])
        if state["alerts"]:
            findings.append(
                Finding(
                    statement="The reviewed alert records contain model detection scores.",
                    source_references=[
                        reference("prediction", item["alert"]["prediction_id"])
                        for item in state["alerts"]
                    ],
                ).model_dump()
            )
        record_stage("analysis_completed")
        return {"findings": findings}

    async def report(state: InvestigationState):
        incident = IncidentEvidence.model_validate(state["incident"])
        references = [reference("incident", incident.id)]
        findings = [Finding.model_validate(item) for item in state["findings"]]
        for finding in findings:
            references.extend(finding.source_references)
        result = InvestigationReport(
            investigation_id=state["investigation_id"],
            incident=incident,
            review_priority=(
                "urgent"
                if incident.severity in {Severity.high, Severity.critical}
                else "standard"
            ),
            alerts=[AlertObservation.model_validate(item) for item in state["alerts"]],
            prediction_sample=state["prediction_sample"],
            findings=findings,
            hypotheses=[],
            missing_evidence=state["missing"],
            confidence_limitations=[
                "Model scores and stored alert membership alone cannot establish that an attack occurred.",
                "The review covers the persisted incident and the bounded alert page.",
            ],
            analyst_actions=[
                "Review the underlying telemetry in an authorized source and corroborate detections."
            ],
            source_references=list(dict.fromkeys(references)),
            status="completed_with_gaps" if state["missing"] else "completed",
            generated_at=datetime.now(timezone.utc),
        )
        return {"report": result.model_dump(mode="json")}

    graph = StateGraph(InvestigationState)
    graph.add_node("triage", triage)
    graph.add_node("evidence", collect)
    graph.add_node("correlation", correlate)
    graph.add_node("analysis", analyze)
    graph.add_node("report", report)
    if review_reputation:
        graph.add_node("enrichment", enrich)
        graph.add_edge("enrichment", "evidence")
    graph.add_edge(START, "triage")
    graph.add_conditional_edges(
        "triage",
        lambda state: "stop" if state.get("failure") else "collect",
        {
            "stop": END,
            "collect": "enrichment" if review_reputation else "evidence",
        },
    )
    graph.add_edge("evidence", "correlation")
    graph.add_edge("correlation", "analysis")
    graph.add_edge("analysis", "report")
    graph.add_edge("report", END)
    return graph.compile()
