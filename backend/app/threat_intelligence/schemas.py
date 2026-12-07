"""Normalized public-IP lookup requests and provider evidence."""

import ipaddress
from typing import Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    field_validator,
)

ProviderName = Literal["abuseipdb", "greynoise"]
Outcome = Literal[
    "found",
    "no_record",
    "rate_limited",
    "provider_auth",
    "unavailable",
    "invalid_response",
]
IPV6_UNICAST = ipaddress.ip_network("2000::/3")
IPV6_EXCLUDED = tuple(
    map(
        ipaddress.ip_network,
        (
            "2001::/32",
            "2002::/16",
            "3fff::/20",
        ),
    )
)
IPV4_EXCLUDED = tuple(
    map(
        ipaddress.ip_network,
        (
            "192.0.0.0/24",
            "192.88.99.0/24",
        ),
    )
)


def public_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError("Enter one public IPv4 or IPv6 address.") from None
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or getattr(address, "scope_id", None)
        or (
            address.version == 4
            and any(address in network for network in IPV4_EXCLUDED)
        )
        or (
            address.version == 6
            and (
                address not in IPV6_UNICAST
                or any(address in network for network in IPV6_EXCLUDED)
            )
        )
    ):
        raise ValueError("Private, special-use, and embedded addresses cannot be sent.")
    return str(address)


class Context(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["alert", "incident"]
    id: int = Field(strict=True, ge=1, le=2147483647)


class Lookup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: str = Field(max_length=64)
    provider: ProviderName
    authorize_external_lookup: StrictBool
    context: Context | None = None

    @field_validator("indicator")
    @classmethod
    def normalize_indicator(cls, value):
        return public_ip(value)


class Signals(BaseModel):
    score: int | None = Field(default=None, ge=0, le=100)
    reports: int | None = Field(default=None, ge=0)
    report_window_days: int | None = None
    classification: Literal["benign", "unknown", "malicious"] | None = None
    noise: bool | None = None
    riot: bool | None = None


class Result(BaseModel):
    status: Outcome
    signals: Signals = Field(default_factory=Signals)
    retry_after: int | None = Field(default=None, ge=1, le=604800)


class Evidence(BaseModel):
    id: int
    provider: ProviderName
    indicator: str
    status: Literal["found", "no_record"]
    signals: Signals
    observed_at: AwareDatetime
    expires_at: AwareDatetime


class LookupResponse(BaseModel):
    status: Outcome
    evidence: Evidence | None = None
    cached: bool = False
    retry_after: int | None = None
