"""Bounded VirusTotal v3 report queries for explicitly approved public indicators."""

from datetime import UTC, datetime
from typing import Annotated, Literal
from urllib.parse import quote

from pydantic import BaseModel, Field

from backend.app.threat_intelligence.indicator_validation import normalize_indicator
from backend.app.threat_intelligence.providers.base import Provider, get
from backend.app.threat_intelligence.schemas import Result, Signals

Count = Annotated[int, Field(strict=True, ge=0, le=2147483647)]
Timestamp = Annotated[int, Field(strict=True, ge=0, le=253402300799)]
STATUSES = ("malicious", "suspicious", "harmless", "undetected", "timeout")


class Attributes(BaseModel):
    last_analysis_stats: dict[str, Count] | None = None
    last_analysis_date: Timestamp | None = None
    reputation: int | None = Field(
        default=None, strict=True, ge=-2147483648, le=2147483647
    )
    categories: dict[str, str] | None = None


class Object(BaseModel):
    id: str = Field(max_length=254)
    type: Literal["ip_address", "domain"]
    attributes: Attributes


def report_path(indicator: str) -> tuple[str, str]:
    value, kind = normalize_indicator(indicator)
    collection = "domains" if kind == "domain" else "ip_addresses"
    return collection, quote(value, safe="")


class VirusTotal(Provider):
    name = "virustotal"
    display_name = "VirusTotal"
    versions = (4, 6)
    supports_domains = True
    publishes_indicators = True
    key_name = "VIRUSTOTAL_API_KEY"
    budget, window_hours, cooldown_seconds = 250, 24, 60
    burst = 4
    max_response_bytes = 256 * 1024
    supports_not_found = True

    def request(self, indicator, key):
        collection, value = report_path(indicator)
        return get(
            f"https://www.virustotal.com/api/v3/{collection}/{value}", {"x-apikey": key}
        )

    def normalize(self, data, indicator):
        if not isinstance(data, dict):
            raise TypeError("Invalid VirusTotal result")
        parsed = Object.model_validate(data["data"])
        value, kind = normalize_indicator(parsed.id)
        expected_kind = "domain" if kind == "domain" else "ip_address"
        if value != indicator or parsed.type != expected_kind:
            raise ValueError("Provider returned a different indicator")
        attributes = parsed.attributes
        stats = {
            key: attributes.last_analysis_stats[key]
            for key in STATUSES
            if attributes.last_analysis_stats and key in attributes.last_analysis_stats
        }
        categories = {
            source: category
            for source, category in list((attributes.categories or {}).items())[:20]
            if len(source) <= 80
            and len(category) <= 120
            and source.isprintable()
            and category.isprintable()
        }
        observed_at = (
            datetime.fromtimestamp(attributes.last_analysis_date, UTC)
            if attributes.last_analysis_date is not None
            else None
        )
        return Result(
            status="found",
            signals=Signals(
                analysis_stats=stats or None,
                reputation=attributes.reputation,
                categories=categories or None,
                provider_observed_at=observed_at,
            ),
        )

    def normalize_not_found(self, data, indicator):
        if not isinstance(data, dict) or not isinstance(data.get("error"), dict):
            raise TypeError("Invalid missing-record response")
        if data["error"].get("code") != "NotFoundError":
            raise ValueError("Invalid missing-record response")
        return Result(status="no_record")
