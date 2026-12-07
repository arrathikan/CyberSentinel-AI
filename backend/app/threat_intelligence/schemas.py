"""Normalized public indicator requests and provider evidence."""

from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    field_validator,
)

from backend.app.threat_intelligence.indicator_validation import (
    IndicatorKind,
    normalize_indicator,
)

ProviderName = Literal["abuseipdb", "greynoise", "virustotal"]
Outcome = Literal[
    "found",
    "no_record",
    "rate_limited",
    "provider_auth",
    "unavailable",
    "invalid_response",
]


class Context(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["alert", "incident"]
    id: int = Field(strict=True, ge=1, le=2147483647)


class IndicatorLookup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: str = Field(max_length=254)
    authorize_external_lookup: StrictBool
    authorize_publication: StrictBool = False
    context: Context | None = None

    @field_validator("indicator")
    @classmethod
    def normalize_value(cls, value):
        return normalize_indicator(value)[0]

    @property
    def indicator_kind(self) -> IndicatorKind:
        return normalize_indicator(self.indicator)[1]


class Lookup(IndicatorLookup):
    provider: ProviderName


class MultiLookup(IndicatorLookup):
    providers: list[ProviderName] = Field(min_length=2, max_length=3)

    @field_validator("providers")
    @classmethod
    def unique_providers(cls, value):
        if len(value) != len(set(value)):
            raise ValueError("Select each provider once.")
        return value


class Signals(BaseModel):
    score: int | None = Field(default=None, ge=0, le=100)
    reports: int | None = Field(default=None, ge=0)
    report_window_days: int | None = None
    classification: Literal["benign", "unknown", "malicious"] | None = None
    noise: bool | None = None
    riot: bool | None = None
    distinct_reporters: int | None = Field(default=None, ge=0)
    country_code: str | None = None
    isp: str | None = None
    usage_type: str | None = None
    reputation: int | None = None
    analysis_stats: (
        dict[str, Annotated[int, Field(strict=True, ge=0, le=2147483647)]] | None
    ) = None
    categories: dict[str, str] | None = None
    provider_observed_at: AwareDatetime | None = None


class Result(BaseModel):
    status: Outcome
    signals: Signals = Field(default_factory=Signals)
    retry_after: int | None = Field(default=None, ge=1, le=604800)


class Evidence(BaseModel):
    id: int
    indicator_id: int
    provider: ProviderName
    indicator: str
    indicator_type: IndicatorKind
    provider_reference: str | None = None
    source_reference: str
    status: Literal["found", "no_record"]
    signals: Signals
    observed_at: AwareDatetime
    expires_at: AwareDatetime


class LookupResponse(BaseModel):
    status: Outcome
    evidence: Evidence | None = None
    cached: bool = False
    retry_after: int | None = None


class SourceOutcome(BaseModel):
    provider: ProviderName
    result: LookupResponse
    detail: str | None = None


class Enrichment(BaseModel):
    indicator: str
    indicator_type: IndicatorKind
    status: Literal["completed", "partial", "unavailable"]
    sources: list[SourceOutcome]


class IncidentReputation(BaseModel):
    incident_id: int
    items: list[Evidence] = Field(max_length=50)
    total: int
    limit: int
    offset: int


class ReputationHistory(BaseModel):
    status: Literal["found", "no_record"]
    items: list[Evidence] = Field(max_length=10)
