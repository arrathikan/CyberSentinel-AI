"""Fixed-destination provider transport with bounded, untrusted JSON responses."""

import asyncio
import json
from abc import ABC, abstractmethod

import httpx
from pydantic import ValidationError

from backend.app.threat_intelligence.schemas import Result


class Provider(ABC):
    name: str
    display_name: str
    versions: tuple[int, ...]
    budget: int
    window_hours: int
    key_name: str
    cooldown_seconds: int
    supports_not_found = False

    @abstractmethod
    def request(self, indicator: str, key: str) -> httpx.Request:
        """Construct a request to the provider's fixed HTTPS resource."""

    @abstractmethod
    def normalize(self, data: object, indicator: str) -> Result:
        """Validate the response and retain only known, minimally necessary facts."""

    def normalize_not_found(self, data: object, indicator: str) -> Result:
        raise ValueError("Provider does not support missing-record responses")

    async def lookup(self, indicator: str, key: str, transport=None) -> Result:
        transport = transport or httpx.AsyncHTTPTransport(trust_env=False, retries=0)
        try:
            async with asyncio.timeout(7), transport:
                # Direct transport avoids request-URL logging by httpx.Client.
                response = await transport.handle_async_request(
                    self.request(indicator, key)
                )
                try:
                    if response.status_code == 429:
                        delay = response.headers.get("Retry-After", "")
                        seconds = (
                            int(delay)
                            if delay.isascii() and delay.isdigit() and len(delay) <= 9
                            else self.cooldown_seconds
                        )
                        return Result(
                            status="rate_limited",
                            retry_after=min(max(seconds, 60), 604800),
                        )
                    if response.status_code in {401, 403}:
                        return Result(status="provider_auth")
                    missing = response.status_code == 404 and self.supports_not_found
                    if response.status_code != 200 and not missing:
                        return Result(status="unavailable")
                    if (
                        response.headers.get("content-encoding", "identity").lower()
                        != "identity"
                    ):
                        return Result(status="invalid_response")
                    body = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(body) + len(chunk) > 65536:
                            return Result(status="invalid_response")
                        body.extend(chunk)
                    data = json.loads(body)
                    return (
                        self.normalize_not_found(data, indicator)
                        if missing
                        else self.normalize(data, indicator)
                    )
                finally:
                    await response.aclose()
        except (TimeoutError, httpx.RequestError, OSError):
            return Result(status="unavailable")
        except (ValidationError, ValueError, TypeError, KeyError, RecursionError):
            return Result(status="invalid_response")


def get(url, headers, **kwargs):
    return httpx.Request(
        "GET",
        url,
        headers={
            **headers,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        },
        extensions={"timeout": {"connect": 3, "read": 4, "write": 3, "pool": 3}},
        **kwargs,
    )
