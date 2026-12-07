"""Normalize public indicator syntax without resolving or contacting the input."""

import ipaddress
import re
from typing import Literal

IndicatorKind = Literal["ipv4", "ipv6", "domain"]
IPV6_UNICAST = ipaddress.ip_network("2000::/3")
IPV6_EXCLUDED = tuple(
    map(ipaddress.ip_network, ("2001::/32", "2002::/16", "3fff::/20"))
)
IPV4_EXCLUDED = tuple(map(ipaddress.ip_network, ("192.0.0.0/24", "192.88.99.0/24")))
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
PRIVATE_SUFFIXES = frozenset(
    {
        "alt",
        "arpa",
        "corp",
        "example",
        "home",
        "internal",
        "invalid",
        "lan",
        "local",
        "localhost",
        "onion",
        "test",
    }
)
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")


def public_ip(value: str) -> str:
    address = ipaddress.ip_address(value.strip())
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or getattr(address, "scope_id", None)
        or (address.version == 4 and any(address in net for net in IPV4_EXCLUDED))
        or (
            address.version == 6
            and (
                address not in IPV6_UNICAST
                or any(address in net for net in IPV6_EXCLUDED)
            )
        )
    ):
        raise ValueError("Private, special-use, and embedded addresses cannot be sent.")
    return str(address)


def public_domain(value: str) -> str:
    # Accept ASCII DNS and already encoded IDNA A-labels for exact policy matching.
    domain = value.strip().lower().removesuffix(".")
    labels = domain.split(".")
    if (
        len(domain) > 253
        or not domain.isascii()
        or len(labels) < 2
        or not all(DOMAIN_LABEL.fullmatch(label) for label in labels)
        or not re.match(r"[a-z]", labels[-1])
        or labels[-1] in PRIVATE_SUFFIXES
        or any(
            domain == suffix or domain.endswith("." + suffix)
            for suffix in RESERVED_DOMAINS
        )
    ):
        raise ValueError("Enter an eligible public domain in ASCII or Punycode.")
    return domain


def normalize_indicator(value: str) -> tuple[str, IndicatorKind]:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return public_domain(value), "domain"
    return public_ip(value), "ipv4" if address.version == 4 else "ipv6"
