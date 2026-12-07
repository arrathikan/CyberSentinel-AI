"""AbuseIPDB Check and GreyNoise Community read-only adapters."""

import ipaddress
from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field

from backend.app.threat_intelligence.providers.base import Provider, get
from backend.app.threat_intelligence.providers.virustotal import VirusTotal
from backend.app.threat_intelligence.schemas import Result, Signals


class AbuseData(BaseModel):
    ipAddress: str
    abuseConfidenceScore: int = Field(strict=True, ge=0, le=100)
    totalReports: int = Field(strict=True, ge=0, le=2147483647)
    numDistinctUsers: int | None = Field(default=None, strict=True, ge=0, le=2147483647)
    lastReportedAt: AwareDatetime | None = None
    countryCode: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    isp: str | None = Field(default=None, max_length=200)
    usageType: str | None = Field(default=None, max_length=100)


class GreyObservation(BaseModel):
    ip: str
    noise: bool = Field(strict=True)
    riot: bool = Field(strict=True)


class GreyData(GreyObservation):
    classification: Literal["benign", "unknown", "malicious"]


class AbuseIPDB(Provider):
    name = "abuseipdb"
    display_name = "AbuseIPDB"
    versions = (4, 6)
    key_name = "ABUSEIPDB_API_KEY"
    budget, window_hours, cooldown_seconds = 250, 24, 86400
    report_window_days = 30

    def request(self, indicator, key):
        return get(
            "https://api.abuseipdb.com/api/v2/check",
            {"Key": key},
            params={
                "ipAddress": indicator,
                "maxAgeInDays": self.report_window_days,
            },
        )

    def normalize(self, data, indicator):
        if not isinstance(data, dict):
            raise TypeError("Invalid provider envelope")
        parsed = AbuseData.model_validate(data["data"])
        if ipaddress.ip_address(parsed.ipAddress) != ipaddress.ip_address(indicator):
            raise ValueError("Provider returned a different indicator")
        return Result(
            status="found",
            signals=Signals(
                score=parsed.abuseConfidenceScore,
                reports=parsed.totalReports,
                report_window_days=self.report_window_days,
                distinct_reporters=parsed.numDistinctUsers,
                country_code=parsed.countryCode,
                isp=parsed.isp if parsed.isp and parsed.isp.isprintable() else None,
                usage_type=parsed.usageType
                if parsed.usageType and parsed.usageType.isprintable()
                else None,
                provider_observed_at=parsed.lastReportedAt,
            ),
        )


class GreyNoise(Provider):
    name = "greynoise"
    display_name = "GreyNoise Community"
    versions = (4,)
    key_name = "GREYNOISE_API_KEY"
    budget, window_hours, cooldown_seconds = 40, 168, 86400
    supports_not_found = True

    def request(self, indicator, key):
        address = ipaddress.IPv4Address(indicator)
        return get(f"https://api.greynoise.io/v3/community/{address}", {"Key": key})

    def normalize(self, data, indicator):
        parsed = GreyData.model_validate(data)
        if parsed.ip != indicator:
            raise ValueError("Provider returned a different indicator")
        return Result(
            status="found",
            signals=Signals(
                classification=parsed.classification,
                noise=parsed.noise,
                riot=parsed.riot,
            ),
        )

    def normalize_not_found(self, data, indicator):
        parsed = GreyObservation.model_validate(data)
        if parsed.ip != indicator or parsed.noise or parsed.riot:
            raise ValueError("Invalid missing-record response")
        return Result(status="no_record")


PROVIDERS = {
    provider.name: provider for provider in (AbuseIPDB(), GreyNoise(), VirusTotal())
}
