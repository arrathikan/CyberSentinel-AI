import asyncio
import json
from datetime import UTC, datetime, timedelta
from functools import partial
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.database.models import (
    Incident,
    IncidentAlert,
    SecurityAlert,
    ThreatIntelLink,
    ThreatIntelObservation,
)
from backend.app.main import app
from backend.app.threat_intelligence.providers.reputation import PROVIDERS
from backend.app.threat_intelligence.schemas import Result, Signals
from backend.app.threat_intelligence.service import (
    incident_reputation,
    reputation_statement,
)
from backend.tests.test_investigations import seed_incident
from backend.tests.test_prediction_alerts import client_and_engine as prediction_fixture

client_and_engine = prediction_fixture
API = "/api/v1/threat-intelligence"
HEADERS = {"Authorization": "Bearer " + "t" * 64}
IP = "8.8.4.4"  # Public service address used only with stubbed transport.
PAYLOAD = {"indicator": IP, "provider": "abuseipdb", "authorize_external_lookup": True}


class Bytes(httpx.AsyncByteStream):
    def __init__(self, body):
        self.body = body

    async def __aiter__(self):
        yield self.body


@pytest.fixture
def authorized(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("THREAT_INTEL_ENABLED", "true")
    monkeypatch.setenv("THREAT_INTEL_OPERATOR_TOKEN", "t" * 64)
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "fixture-only")
    monkeypatch.delenv("GREYNOISE_API_KEY", raising=False)
    monkeypatch.delenv("THREAT_INTEL_DENY_CIDRS", raising=False)
    monkeypatch.delenv("THREAT_INTEL_PUBLIC_DOMAINS", raising=False)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("VIRUSTOTAL_ALLOW_PUBLICATION", raising=False)


@pytest.fixture
def local_client(client_and_engine):
    _, engine = client_and_engine

    def request(method, path, **options):
        async def send():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 12345)),
                base_url="http://test",
            ) as client:
                return await client.request(method, path, **options)

        return asyncio.run(send())

    return SimpleNamespace(
        get=partial(request, "GET"), post=partial(request, "POST")
    ), engine


def test_official_abuseipdb_request_and_response():
    def respond(request):
        assert request.method == "GET"
        assert request.url.scheme == "https"
        assert request.url.host == "api.abuseipdb.com"
        assert request.url.path == "/api/v2/check"
        assert dict(request.url.params) == {"ipAddress": IP, "maxAgeInDays": "30"}
        assert request.headers["Key"] == "fixture-only"
        data = {
            "ipAddress": IP,
            "abuseConfidenceScore": 37,
            "totalReports": 6,
            "numDistinctUsers": 4,
            "lastReportedAt": "2026-11-17T08:24:00+00:00",
            "countryCode": "US",
            "isp": "Fixture network",
            "usageType": "Data Center/Web Hosting/Transit",
            "domain": "discarded.example",
            "isPublic": True,
        }
        return httpx.Response(200, stream=Bytes(json.dumps({"data": data}).encode()))

    result = asyncio.run(
        PROVIDERS["abuseipdb"].lookup(IP, "fixture-only", httpx.MockTransport(respond))
    )
    assert result.model_dump(mode="json", exclude_none=True) == {
        "status": "found",
        "signals": {
            "score": 37,
            "reports": 6,
            "report_window_days": 30,
            "distinct_reporters": 4,
            "provider_observed_at": "2026-11-17T08:24:00Z",
            "country_code": "US",
            "isp": "Fixture network",
            "usage_type": "Data Center/Web Hosting/Transit",
        },
    }


@pytest.mark.parametrize(
    ("code", "body", "headers", "outcome"),
    [
        (
            200,
            b'{"ip":"8.8.4.4","classification":"unknown","noise":true,"riot":false}',
            {},
            "found",
        ),
        (
            200,
            b'{"ip":"1.1.1.1","classification":"unknown","noise":true,"riot":false}',
            {},
            "invalid_response",
        ),
        (200, b"<html>", {}, "invalid_response"),
        (200, b"x" * 65537, {}, "invalid_response"),
        (200, b"compressed", {"Content-Encoding": "gzip"}, "invalid_response"),
        (404, b'{"ip":"8.8.4.4","noise":false,"riot":false}', {}, "no_record"),
        (404, b"<html>Resource missing</html>", {}, "invalid_response"),
        (401, b"", {}, "provider_auth"),
        (429, b"", {"Retry-After": "123"}, "rate_limited"),
        (302, b"", {"Location": "http://localhost"}, "unavailable"),
        (502, b"", {}, "unavailable"),
    ],
)
def test_greynoise_fixed_destination_and_failures(code, body, headers, outcome):
    def respond(request):
        assert request.url == f"https://api.greynoise.io/v3/community/{IP}"
        assert request.headers["Key"] == "fixture-only"
        return httpx.Response(code, headers=headers, stream=Bytes(body))

    result = asyncio.run(
        PROVIDERS["greynoise"].lookup(IP, "fixture-only", httpx.MockTransport(respond))
    )
    assert result.status == outcome
    if code == 429:
        assert result.retry_after == 123
    if outcome == "found":
        assert result.signals == Signals(
            classification="unknown", noise=True, riot=False
        )


def test_transport_failure_is_redacted():
    def timeout(request):
        raise httpx.ReadTimeout("fixture key and indicator", request=request)

    result = asyncio.run(
        PROVIDERS["abuseipdb"].lookup(IP, "fixture-only", httpx.MockTransport(timeout))
    )
    assert result == Result(status="unavailable")


def test_credentials_locality_and_size(local_client, authorized, monkeypatch):
    client, _ = local_client
    assert client.get(API + "/providers").status_code == 401
    response = client.get(API + "/providers", headers=HEADERS)
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json()["providers"][0]["configured"]
    assert "fixture-only" not in response.text
    assert (
        client.post(API + "/lookups", headers=HEADERS, content=b"x" * 4097).status_code
        == 413
    )

    async def outside():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("198.51.100.2", 4321)),
            base_url="http://test",
        ) as remote:
            return await remote.get(API + "/providers", headers=HEADERS)

    assert asyncio.run(outside()).status_code == 403
    monkeypatch.setenv("APP_ENV", "production")
    assert client.get(API + "/providers", headers=HEADERS).status_code == 503


def test_policy_rejects_inputs_before_egress(local_client, authorized, monkeypatch):
    client, _ = local_client

    async def unexpected(*_):
        pytest.fail("Guarded requests must never reach a provider")

    for provider in PROVIDERS.values():
        monkeypatch.setattr(provider, "lookup", unexpected)

    for indicator in (
        "10.1.2.3",
        "172.20.3.4",
        "192.168.1.1",
        "127.0.0.1",
        "100.64.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "192.0.2.19",
        "fc00::1",
        "ff02::1",
        "fe80::1%en0",
        "::1",
        "::ffff:8.8.8.8",
        "64:ff9b::a00:1",
        "2002:a00:1::1",
        "192.0.0.9",
        "3fff::1",
        "1.2.3.4/24",
        "example.com",
        "https://8.8.8.8",
    ):
        reply = client.post(
            API + "/lookups", json={**PAYLOAD, "indicator": indicator}, headers=HEADERS
        )
        assert reply.status_code == 422, indicator
        assert indicator not in reply.text
        assert reply.headers["Cache-Control"] == "no-store"

    for changes, status in (
        ({"authorize_external_lookup": False}, 422),
        ({"authorize_external_lookup": "true"}, 422),
        ({"context": {"kind": "incident", "id": 2147483647}}, 404),
        ({"indicator": "2606:4700:4700::1111", "provider": "greynoise"}, 422),
        ({"provider": "greynoise"}, 503),
        ({"arbitrary-sensitive-text": 1}, 422),
    ):
        reply = client.post(
            API + "/lookups", json={**PAYLOAD, **changes}, headers=HEADERS
        )
        assert reply.status_code == status
        assert "arbitrary-sensitive-text" not in reply.text
    monkeypatch.setenv("THREAT_INTEL_DENY_CIDRS", "8.8.4.0/24")
    assert (
        client.post(API + "/lookups", json=PAYLOAD, headers=HEADERS).status_code == 422
    )
    monkeypatch.setenv("THREAT_INTEL_DENY_CIDRS", "not-a-network")
    assert (
        client.post(API + "/lookups", json=PAYLOAD, headers=HEADERS).status_code == 503
    )


def test_persistence_cache_and_context_inheritance(
    local_client, authorized, monkeypatch
):
    client, engine = local_client
    incident_id = seed_incident(engine)
    unrelated_id = seed_incident(engine)
    calls = []

    async def response(indicator, key):
        calls.append((indicator, key))
        return Result(
            status="found", signals=Signals(score=37, reports=6, report_window_days=30)
        )

    monkeypatch.setattr(PROVIDERS["abuseipdb"], "lookup", response)
    alert_id = client.post(
        "/api/v1/predict", json={"features": {"score": 0.95}}
    ).json()["alert_id"]
    with Session(engine) as db, db.begin():
        db.add(
            IncidentAlert(
                incident_id=incident_id,
                alert_id=alert_id,
                correlation_reason="fixture",
                observed_at=datetime.now(UTC),
                created_at=datetime.now(UTC),
            )
        )

    def submit(kind, record_id):
        return client.post(
            API + "/lookups",
            headers=HEADERS,
            json={
                **PAYLOAD,
                "context": {"kind": kind, "id": record_id},
            },
        ).json()

    original = submit("alert", alert_id)
    assert original["status"] == "found"
    assert original["cached"] is False
    observation_id = original["evidence"]["id"]
    assert submit("alert", alert_id)["cached"]
    assert submit("incident", incident_id)["evidence"]["id"] == observation_id
    assert calls == [(IP, "fixture-only")]

    def history(kind, record_id, **params):
        return client.get(
            API + "/observations",
            headers=HEADERS,
            params={
                "context_kind": kind,
                "context_id": record_id,
                **params,
            },
        ).json()

    assert history("alert", alert_id)["total"] == 1
    assert history("incident", incident_id)["total"] == 1
    assert history("incident", incident_id, offset=1)["items"] == []
    assert history("incident", unrelated_id)["total"] == 0
    assert (
        client.get(f"{API}/observations/{observation_id}", headers=HEADERS).json()
        == original["evidence"]
    )

    with Session(engine) as db, db.begin():
        evidence = incident_reputation(db, incident_id).items
        assert len(evidence) == 1
        statement, source = (
            reputation_statement(evidence[0]),
            evidence[0].source_reference,
        )
        assert source == f"urn:cybersentinel:threat-intel:{observation_id}"
        assert IP not in statement and "37/100" in statement
        assert (
            db.scalar(
                select(func.count())
                .select_from(ThreatIntelLink)
                .where(
                    ThreatIntelLink.observation_id == observation_id,
                )
            )
            == 2
        )
        assert db.get(SecurityAlert, alert_id).status == "open"
        assert db.get(Incident, incident_id).status == "open"
        observation = db.get(ThreatIntelObservation, observation_id)
        observation.started_at = datetime.now(UTC) - timedelta(days=31)

    assert history("incident", incident_id)["total"] == 0
    new_lookup = client.post(
        API + "/lookups",
        headers=HEADERS,
        json={
            **PAYLOAD,
            "indicator": "8.8.8.8",
        },
    )
    assert new_lookup.json()["evidence"]["indicator"] == "8.8.8.8"
    with Session(engine) as db:
        assert (
            db.scalar(
                select(ThreatIntelObservation).where(
                    ThreatIntelObservation.indicator.has(value=IP),
                    ThreatIntelObservation.provider == "abuseipdb",
                )
            )
            is None
        )


def test_provider_cooldown_and_failure_privacy(local_client, authorized, monkeypatch):
    client, engine = local_client
    calls = []
    monkeypatch.setenv("GREYNOISE_API_KEY", "fixture-only")

    async def rate_limited(indicator, key):
        calls.append((indicator, key))
        return Result(status="rate_limited", retry_after=180)

    monkeypatch.setattr(PROVIDERS["greynoise"], "lookup", rate_limited)
    payload = {**PAYLOAD, "provider": "greynoise"}
    response = client.post(API + "/lookups", json=payload, headers=HEADERS)
    assert response.json() == {
        "status": "rate_limited",
        "evidence": None,
        "cached": False,
        "retry_after": 180,
    }
    response = client.post(
        API + "/lookups", json={**payload, "indicator": "9.9.9.9"}, headers=HEADERS
    )
    assert response.json()["status"] == "rate_limited"
    assert 1 <= response.json()["retry_after"] <= 180
    assert calls == [(IP, "fixture-only")]
    with Session(engine) as db:
        row = db.scalar(
            select(ThreatIntelObservation)
            .where(
                ThreatIntelObservation.provider == "greynoise",
            )
            .order_by(ThreatIntelObservation.id.desc())
            .limit(1)
        )
        assert (
            row.status == "rate_limited"
            and row.indicator_id is None
            and row.signals == {}
        )


@pytest.mark.parametrize(
    ("value", "normalized", "kind"),
    [
        (" 8.8.4.4 ", "8.8.4.4", "ipv4"),
        ("2606:4700:4700:0::1111", "2606:4700:4700::1111", "ipv6"),
        (" WWW.IANA.ORG. ", "www.iana.org", "domain"),
        ("xn--bcher-kva.de", "xn--bcher-kva.de", "domain"),
    ],
)
def test_indicator_validation(value, normalized, kind):
    from backend.app.threat_intelligence.indicator_validation import normalize_indicator

    assert normalize_indicator(value) == (normalized, kind)


@pytest.mark.parametrize(
    "value",
    [
        "http://www.iana.org",
        "www.iana.org:443",
        "a@www.iana.org",
        "*.iana.org",
        "www..iana.org",
        "-www.iana.org",
        "internal",
        "dev.internal",
        "a.example.org",
        "dev.onion",
        "foo.localhost",
        "www.iana.org..",
        "127.0.0.1.",
        "::1",
        "10.3.4.5",
        "www.iana.org/new",
    ],
)
def test_invalid_or_special_domains(value):
    from backend.app.threat_intelligence.indicator_validation import normalize_indicator

    with pytest.raises(ValueError):
        normalize_indicator(value)


@pytest.mark.parametrize(
    ("indicator", "kind", "path"),
    [
        (
            "2606:4700:4700::1111",
            "ip_address",
            "/api/v3/ip_addresses/2606%3A4700%3A4700%3A%3A1111",
        ),
        ("www.iana.org", "domain", "/api/v3/domains/www.iana.org"),
    ],
)
def test_official_virustotal_fields(indicator, kind, path):
    def respond(request):
        assert request.url.host == "www.virustotal.com"
        assert request.url.scheme == "https" and request.method == "GET"
        assert request.url.raw_path.decode() == path
        assert request.headers["x-apikey"] == "fixture-only"
        body = {
            "data": {
                "type": kind,
                "id": indicator,
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 3,
                        "suspicious": 1,
                        "undetected": 81,
                    },
                    "reputation": -2,
                    "categories": {"Fixture provider": "miscellaneous"},
                    "last_analysis_date": 1800000000,
                    "last_analysis_results": {"omitted": "untrusted text"},
                },
            }
        }
        return httpx.Response(200, stream=Bytes(json.dumps(body).encode()))

    result = asyncio.run(
        PROVIDERS["virustotal"].lookup(
            indicator, "fixture-only", httpx.MockTransport(respond)
        )
    )
    assert result.status == "found"
    assert result.signals.reputation == -2
    assert result.signals.analysis_stats == {
        "malicious": 3,
        "suspicious": 1,
        "undetected": 81,
    }
    assert result.signals.provider_observed_at == datetime.fromtimestamp(
        1800000000, UTC
    )
    assert "untrusted text" not in result.model_dump_json()


def test_domain_opt_ins_persistence_and_cache_expiry(
    local_client, authorized, monkeypatch
):
    client, engine = local_client
    calls = []
    original = PROVIDERS["virustotal"].lookup

    async def lookup(indicator, key):
        def reply(request):
            calls.append(request.url.path)
            contents = {
                "data": {
                    "id": indicator,
                    "type": "domain",
                    "attributes": {
                        "last_analysis_stats": {"malicious": 0},
                        "last_analysis_date": 1800000000,
                    },
                }
            }
            return httpx.Response(200, stream=Bytes(json.dumps(contents).encode()))

        return await original(indicator, key, httpx.MockTransport(reply))

    monkeypatch.setattr(PROVIDERS["virustotal"], "lookup", lookup)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "fixture-only")
    monkeypatch.setenv("VIRUSTOTAL_ACCOUNT_MODE", "research")
    monkeypatch.setenv("THREAT_INTEL_CACHE_SECONDS", "120")
    incident_id = seed_incident(engine)
    payload = {
        **PAYLOAD,
        "indicator": " WWW.IANA.ORG. ",
        "provider": "virustotal",
        "context": {"kind": "incident", "id": incident_id},
        "authorize_publication": True,
    }

    def submit(**changes):
        return client.post(
            API + "/lookup", json={**payload, **changes}, headers=HEADERS
        )

    assert submit().status_code == 422
    monkeypatch.setenv("THREAT_INTEL_PUBLIC_DOMAINS", "www.iana.org")
    assert submit().status_code == 503
    monkeypatch.setenv("VIRUSTOTAL_ALLOW_PUBLICATION", "true")
    assert submit(authorize_publication=False).status_code == 422
    assert not calls
    found = submit().json()["evidence"]
    assert found["indicator"] == "www.iana.org" and found["indicator_type"] == "domain"
    assert found["signals"]["analysis_stats"] == {"malicious": 0}
    assert (
        found["provider_reference"]
        == "https://www.virustotal.com/gui/domain/www.iana.org"
    )
    assert datetime.fromisoformat(found["expires_at"]) - datetime.fromisoformat(
        found["observed_at"]
    ) == timedelta(seconds=120)
    assert submit().json()["cached"]
    assert calls == ["/api/v3/domains/www.iana.org"]

    with Session(engine) as db, db.begin():
        db.get(ThreatIntelObservation, found["id"]).expires_at = datetime.now(
            UTC
        ) - timedelta(seconds=1)
    refreshed = submit().json()["evidence"]
    assert (
        refreshed["id"] != found["id"]
        and refreshed["indicator_id"] == found["indicator_id"]
    )
    observations = client.get(
        API + f"/indicators/{found['indicator_id']}", headers=HEADERS
    ).json()
    assert [item["id"] for item in observations["items"]] == [
        refreshed["id"],
        found["id"],
    ]
    incident_history = client.get(
        API + f"/incidents/{incident_id}", headers=HEADERS
    ).json()
    assert incident_history["items"] == observations["items"]


def test_multi_provider_partial_results(local_client, authorized, monkeypatch):
    client, _ = local_client

    async def lookup(indicator, key):
        assert indicator == "8.26.56.26"
        return Result(status="found", signals=Signals(score=19))

    monkeypatch.setattr(PROVIDERS["abuseipdb"], "lookup", lookup)
    response = client.post(
        API + "/lookup",
        headers=HEADERS,
        json={
            "indicator": "8.26.56.26",
            "providers": ["abuseipdb", "virustotal"],
            "authorize_external_lookup": True,
            "authorize_publication": True,
        },
    )
    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "partial"
    assert [
        (entry["provider"], entry["result"]["status"]) for entry in result["sources"]
    ] == [
        ("abuseipdb", "found"),
        ("virustotal", "unavailable"),
    ]
    assert result["sources"][0]["result"]["evidence"]["signals"]["score"] == 19
    assert result["sources"][1]["result"]["evidence"] is None
