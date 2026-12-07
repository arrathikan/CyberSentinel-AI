"""Bounded Ethernet capture inspection. Runs in a separate Python process."""

import json
import resource
import struct
import sys
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from hashlib import blake2b
from secrets import token_bytes

NANOSECONDS = 1_000_000_000
IDLE_SECONDS = 30
ACTIVE_SECONDS = 120
MAX_TIMESTAMP = 253402300799999999999
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
BYTE_ORDER = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}


class CaptureError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def invalid():
    return CaptureError("invalid_capture", "The capture is corrupted or truncated.")


def unsupported(message):
    return CaptureError("unsupported_capture", message)


def read_pcap(data, order, resolution):
    if len(data) < 24:
        raise invalid()
    major, minor, _, _, snaplen, linktype = struct.unpack_from(
        order + "HHIIII", data, 4
    )
    if (major, minor) != (2, 4) or linktype != 1:
        raise unsupported(
            "Classic PCAP requires version 2.4 and Ethernet without link flags."
        )
    if not snaplen:
        raise invalid()
    cursor = 24
    while cursor < len(data):
        if len(data) - cursor < 16:
            raise invalid()
        seconds, fraction, captured, original = struct.unpack_from(
            order + "4I", data, cursor
        )
        cursor += 16
        if fraction >= NANOSECONDS // resolution or captured > min(
            original, snaplen, len(data) - cursor
        ):
            raise invalid()
        yield (
            seconds * NANOSECONDS + fraction * resolution,
            data[cursor : cursor + captured],
            original,
        )
        cursor += captured


def options(data, order):
    cursor = 0
    while cursor < len(data):
        if len(data) - cursor < 4:
            raise invalid()
        code, size = struct.unpack_from(order + "HH", data, cursor)
        start = cursor + 4
        cursor = start + ((size + 3) & ~3)
        if cursor > len(data):
            raise invalid()
        if code == 0:
            if size or cursor != len(data):
                raise invalid()
            return
        yield code, data[start : start + size]


def read_pcapng(data):
    if len(data) < 28 or bytes(data[8:12]) not in BYTE_ORDER:
        raise invalid()
    order = BYTE_ORDER[bytes(data[8:12])]
    cursor = 0
    interface = None
    while cursor < len(data):
        if len(data) - cursor < 12:
            raise invalid()
        block, size = struct.unpack_from(order + "II", data, cursor)
        if size < 12 or size % 4 or size > len(data) - cursor:
            raise invalid()
        end = cursor + size
        if struct.unpack_from(order + "I", data, end - 4)[0] != size:
            raise invalid()
        body = data[cursor + 8 : end - 4]
        if block == 0x0A0D0D0A:
            if cursor:
                raise unsupported("PCAPNG requires a single section.")
            if len(body) < 16:
                raise invalid()
            major, minor, section_size = struct.unpack_from(order + "HHq", body, 4)
            if (major, minor) != (1, 0):
                raise unsupported("PCAPNG requires version 1.0.")
            if section_size != -1 and (
                section_size < 0 or end + section_size != len(data)
            ):
                raise invalid()
            deque(options(body[16:], order), maxlen=0)
        elif block == 1:
            if interface is not None:
                raise unsupported("PCAPNG requires a single capture interface.")
            if len(body) < 8:
                raise invalid()
            linktype, _, snaplen = struct.unpack_from(order + "HHI", body)
            if linktype != 1:
                raise unsupported("PCAPNG requires an Ethernet interface.")
            resolution, offset = 1_000_000, 0
            seen_time_options = set()
            for code, value in options(body[8:], order):
                if code in (9, 14):
                    if code in seen_time_options:
                        raise invalid()
                    seen_time_options.add(code)
                if code == 9:
                    if len(value) != 1:
                        raise invalid()
                    base, exponent = (
                        (2, value[0] & 127) if value[0] & 128 else (10, value[0])
                    )
                    if exponent > (63 if base == 2 else 18):
                        raise unsupported("Unsupported PCAPNG timestamp resolution.")
                    resolution = base**exponent
                if code == 14:
                    if len(value) != 8:
                        raise invalid()
                    offset = struct.unpack_from(order + "q", value)[0]
            interface = (snaplen, resolution, offset)
        elif block == 6:
            if interface is None or len(body) < 20:
                raise invalid()
            idx, high, low, captured, original = struct.unpack_from(order + "5I", body)
            snaplen, resolution, offset = interface
            padding_end = 20 + ((captured + 3) & ~3)
            if (
                idx != 0
                or captured > original
                or (snaplen and captured > snaplen)
                or padding_end > len(body)
            ):
                raise invalid()
            deque(options(body[padding_end:], order), maxlen=0)
            timestamp = (
                ((high << 32) | low) * NANOSECONDS
            ) // resolution + offset * NANOSECONDS
            yield timestamp, body[20 : 20 + captured], original
        elif block in (2, 3):
            raise unsupported("PCAPNG requires timestamped Enhanced Packet Blocks.")
        cursor = end


def transport(frame, original):
    """Return only address, port, protocol and TCP closing flags."""
    if len(frame) < 14:
        return "incomplete_headers"
    kind = int.from_bytes(frame[12:14], "big")
    return ip_transport(frame[14:], original - 14, kind)


def ip_transport(frame, original, kind):
    if kind == 0x0800:
        if len(frame) < 20 or frame[0] >> 4 != 4:
            return "incomplete_headers"
        header_length = (frame[0] & 15) * 4
        total_length = int.from_bytes(frame[2:4], "big")
        if (
            header_length < 20
            or header_length > total_length
            or total_length > original
        ):
            return "incomplete_headers"
        if int.from_bytes(frame[6:8], "big") & 0x3FFF:
            return "unsupported_packets"
        protocol, source, destination = (
            frame[9],
            bytes(frame[12:16]),
            bytes(frame[16:20]),
        )
        header = frame[header_length:total_length]
    elif kind == 0x86DD:
        if len(frame) < 40 or frame[0] >> 4 != 6:
            return "incomplete_headers"
        payload_length = int.from_bytes(frame[4:6], "big")
        if 40 + payload_length > original:
            return "incomplete_headers"
        protocol, source, destination = (
            frame[6],
            bytes(frame[8:24]),
            bytes(frame[24:40]),
        )
        header = frame[40 : 40 + payload_length]
    else:
        return "unsupported_packets"
    if protocol not in (6, 17):
        return "unsupported_packets"
    if len(header) < (20 if protocol == 6 else 8):
        return "incomplete_headers"
    flags = 0
    if protocol == 6:
        size = (header[12] >> 4) * 4
        if not 20 <= size <= len(header):
            return "incomplete_headers"
        flags = header[13]
    elif int.from_bytes(header[4:6], "big") < 8:
        return "incomplete_headers"
    src_port, dst_port = struct.unpack_from("!HH", header)
    return protocol, (source, src_port), (destination, dst_port), flags


def isotime(timestamp):
    return (EPOCH + timedelta(microseconds=timestamp // 1000)).isoformat()


@dataclass
class Flow:
    number: int
    protocol: int
    source: tuple[bytes, int]
    destination: tuple[bytes, int]
    start: int
    end: int
    packets: list[int] = field(default_factory=lambda: [0, 0])
    wire_bytes: list[int] = field(default_factory=lambda: [0, 0])
    fin: set[int] = field(default_factory=set)
    truncated: bool = False
    close_reason: str = "capture_end"

    def observe(self, timestamp, source, original, truncated, flags):
        direction = int(source != self.source)
        self.end = timestamp
        self.packets[direction] += 1
        self.wire_bytes[direction] += original
        self.truncated |= truncated
        if flags & 1:
            self.fin.add(direction)
        if flags & 4 or len(self.fin) == 2:
            self.close_reason = "tcp_reset" if flags & 4 else "tcp_fin"
            return True
        return False

    def report(self, secret):
        return {
            "flow_number": self.number,
            "protocol": "tcp" if self.protocol == 6 else "udp",
            "source": blake2b(self.source[0], key=secret, digest_size=8).hexdigest(),
            "destination": blake2b(
                self.destination[0], key=secret, digest_size=8
            ).hexdigest(),
            "source_port": self.source[1],
            "destination_port": self.destination[1],
            "started_at": isotime(self.start),
            "ended_at": isotime(self.end),
            "duration_us": (self.end - self.start) // 1000,
            "forward_packets": self.packets[0],
            "reverse_packets": self.packets[1],
            "forward_wire_bytes": self.wire_bytes[0],
            "reverse_wire_bytes": self.wire_bytes[1],
            "close_reason": self.close_reason,
            "incomplete": self.truncated or not self.packets[1],
        }


def inspect_capture(raw, extension, max_packets, max_flows):
    data = memoryview(raw)
    magic = raw[:4]
    if magic in PCAP_MAGICS and extension == ".pcap":
        records = read_pcap(data, *PCAP_MAGICS[magic])
    elif magic == PCAPNG_MAGIC and extension == ".pcapng":
        records = read_pcapng(data)
    elif not raw:
        raise CaptureError("empty_capture", "The capture contains no packets.")
    else:
        raise unsupported(
            "The file contents do not match the supported PCAP or PCAPNG extension."
        )

    counts = Counter(
        total_packets=0,
        unsupported_packets=0,
        incomplete_headers=0,
        truncated_frames=0,
        out_of_order_packets=0,
    )
    flows = []
    active = {}
    for timestamp, frame, original in records:
        counts["total_packets"] += 1
        if counts["total_packets"] > max_packets:
            raise CaptureError("packet_limit", "The capture exceeds the packet limit.")
        if not 0 <= timestamp <= MAX_TIMESTAMP:
            raise invalid()
        truncated = len(frame) < original
        if truncated:
            counts["truncated_frames"] += 1
        fields = transport(frame, original)
        if isinstance(fields, str):
            counts[fields] += 1
            continue
        protocol, source, destination, flags = fields
        key = (protocol, *sorted((source, destination)))
        flow = active.get(key)
        if flow and timestamp < flow.end:
            counts["out_of_order_packets"] += 1
            flow.truncated = True
            continue
        if flow and timestamp - flow.start >= ACTIVE_SECONDS * NANOSECONDS:
            flow.close_reason = "active_timeout"
            flow = None
        if flow and timestamp - flow.end >= IDLE_SECONDS * NANOSECONDS:
            flow.close_reason = "idle_timeout"
            flow = None
        if flow is None:
            if len(flows) == max_flows:
                raise CaptureError("flow_limit", "The capture exceeds the flow limit.")
            flow = Flow(
                len(flows) + 1, protocol, source, destination, timestamp, timestamp
            )
            flows.append(flow)
            active[key] = flow
        if flow.observe(timestamp, source, original, truncated, flags):
            del active[key]
    if not counts["total_packets"]:
        raise CaptureError("empty_capture", "The capture contains no packets.")
    secret = token_bytes(32)
    return {"packets": dict(counts), "flows": [flow.report(secret) for flow in flows]}


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
    resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (128 * 1024 * 1024,) * 2)
    extension, packet_limit, flow_limit, byte_limit = sys.argv[1:]
    maximum = int(byte_limit)
    raw = sys.stdin.buffer.read(maximum + 1)
    try:
        if len(raw) > maximum:
            raise CaptureError("upload_limit", "The capture exceeds the upload limit.")
        result = inspect_capture(raw, extension, int(packet_limit), int(flow_limit))
    except CaptureError as exc:
        result = {"error": {"code": exc.code, "message": str(exc)}}
    json.dump(result, sys.stdout, separators=(",", ":"))
