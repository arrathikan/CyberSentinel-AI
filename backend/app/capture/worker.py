"""Read-only capture subprocess. Its wire protocol carries derived JSON only."""

import ctypes as c
import json
import resource
import select
import socket
import sys
import time
from collections import deque
from contextlib import contextmanager
from ctypes.util import find_library

from backend.app.services.pcap_extraction import (
    MAX_TIMESTAMP,
    NANOSECONDS,
    Flow,
    ip_transport,
    isotime,
    transport,
)

SNAPLEN = 96
LINK_TYPES = {0: "loopback", 1: "ethernet"}
FLOW_LIMIT = 512
RECENT_LIMIT = 20


class CaptureError(Exception):
    pass


class PacketHeader(c.Structure):
    _fields_ = [
        ("seconds", c.c_long),
        ("microseconds", c.c_long),
        ("captured", c.c_uint32),
        ("original", c.c_uint32),
    ]


class Filter(c.Structure):
    _fields_ = [("length", c.c_uint), ("instructions", c.c_void_p)]


def library():
    if sys.platform == "darwin":
        return c.CDLL("/usr/lib/libpcap.A.dylib")
    if sys.platform.startswith("linux"):
        name = find_library("pcap")
        if name:
            return c.CDLL(name)
    raise OSError("libpcap unavailable")


@contextmanager
def capture(interface, expression):
    pcap = library()
    ptr = c.c_void_p
    char = c.c_char_p
    integer = c.c_int
    signatures = {
        "pcap_create": (ptr, [char, char]),
        "pcap_set_snaplen": (integer, [ptr, integer]),
        "pcap_set_promisc": (integer, [ptr, integer]),
        "pcap_set_timeout": (integer, [ptr, integer]),
        "pcap_set_immediate_mode": (integer, [ptr, integer]),
        "pcap_set_buffer_size": (integer, [ptr, integer]),
        "pcap_activate": (integer, [ptr]),
        "pcap_datalink": (integer, [ptr]),
        "pcap_setnonblock": (integer, [ptr, integer, char]),
        "pcap_compile": (integer, [ptr, c.POINTER(Filter), char, integer, c.c_uint32]),
        "pcap_setfilter": (integer, [ptr, c.POINTER(Filter)]),
        "pcap_freecode": (None, [c.POINTER(Filter)]),
        "pcap_next_ex": (
            integer,
            [ptr, c.POINTER(c.POINTER(PacketHeader)), c.POINTER(ptr)],
        ),
        "pcap_stats": (integer, [ptr, ptr]),
        "pcap_close": (None, [ptr]),
    }
    for name, (result, arguments) in signatures.items():
        fn = getattr(pcap, name)
        fn.restype, fn.argtypes = result, arguments

    error = c.create_string_buffer(256)
    handle = pcap.pcap_create(interface.encode(), error)
    if not handle:
        raise CaptureError("interface_unavailable")

    try:
        for setting, value in (
            ("snaplen", SNAPLEN),
            ("promisc", 0),
            ("timeout", 100),
            ("buffer_size", 512 * 1024),
            ("immediate_mode", 1),
        ):
            if getattr(pcap, f"pcap_set_{setting}")(handle, value):
                raise CaptureError("capture_configuration_failed")

        result = pcap.pcap_activate(handle)
        if result in {-8, -11}:
            raise CaptureError("capture_permission_denied")
        if result < 0:
            raise CaptureError("interface_unavailable")
        link = pcap.pcap_datalink(handle)
        if link not in LINK_TYPES:
            raise CaptureError("unsupported_link_type")

        program = Filter()
        if pcap.pcap_compile(
            handle, c.byref(program), expression.encode(), 1, 0xFFFFFFFF
        ):
            raise CaptureError("invalid_capture_filter")
        try:
            if pcap.pcap_setfilter(handle, c.byref(program)):
                raise CaptureError("invalid_capture_filter")
        finally:
            pcap.pcap_freecode(c.byref(program))
        if pcap.pcap_setnonblock(handle, 1, error):
            raise CaptureError("capture_configuration_failed")

        yield pcap, handle, link
    finally:
        pcap.pcap_close(handle)


def decode(frame, original, link):
    if link == 1:
        return transport(frame, original)
    if link != 0:
        return "unsupported_packets"
    if len(frame) < 4:
        return "incomplete_headers"
    family = int.from_bytes(frame[:4], sys.byteorder)
    protocol = {socket.AF_INET: 0x0800, socket.AF_INET6: 0x86DD}.get(family)
    if protocol is None:
        return "unsupported_packets"
    return ip_transport(frame[4:], original - 4, protocol)


class Flows:
    def __init__(self, idle, active, capacity=FLOW_LIMIT):
        self.idle = idle * NANOSECONDS
        self.lifetime = active * NANOSECONDS
        self.capacity = capacity
        self.active = {}
        self.recent = deque(maxlen=RECENT_LIMIT)
        self.packets = self.started = self.completed = self.incomplete = 0
        self.unsupported = self.errors = self.capacity_drops = self.snap_truncated = 0

    def close(self, key, reason):
        flow, _, _ = self.active.pop(key)
        self.completed += 1
        incomplete = flow.truncated or flow.packets[1] == 0
        self.incomplete += int(incomplete)
        self.recent.append(
            {
                "id": flow.number,
                "protocol": "tcp" if flow.protocol == 6 else "udp",
                "started_at": isotime(flow.start),
                "ended_at": isotime(flow.end),
                "duration_us": (flow.end - flow.start) // 1_000,
                "forward_packets": flow.packets[0],
                "reverse_packets": flow.packets[1],
                "forward_wire_bytes": flow.wire_bytes[0],
                "reverse_wire_bytes": flow.wire_bytes[1],
                "termination": reason,
                "incomplete": incomplete,
            }
        )

    def reason(self, now, opened, seen):
        if now - opened >= self.lifetime:
            return "active_timeout"
        if now - seen >= self.idle:
            return "idle_timeout"
        return None

    def expire(self, now, stopping=False):
        for key, (_, opened, seen) in list(self.active.items()):
            reason = "capture_end" if stopping else self.reason(now, opened, seen)
            if reason:
                self.close(key, reason)

    def observe(self, frame, size, stamp, clock, link):
        self.packets += 1
        self.snap_truncated += int(len(frame) < size)
        if not 0 <= stamp <= MAX_TIMESTAMP:
            self.errors += 1
            return
        decoded = decode(frame, size, link)
        if decoded == "unsupported_packets":
            self.unsupported += 1
            return
        if isinstance(decoded, str):
            self.errors += 1
            return

        protocol, source, destination, flags = decoded
        key = (protocol, *sorted((source, destination)))
        previous = self.active.get(key)
        if previous:
            flow, opened, seen = previous
            if reason := self.reason(clock, opened, seen):
                self.close(key, reason)
                previous = None
        if previous is None:
            if len(self.active) >= self.capacity:
                self.capacity_drops += 1
                return
            self.started += 1
            flow = Flow(self.started, protocol, source, destination, stamp, stamp)
            opened = clock
        if stamp < flow.end:
            self.errors += 1
            flow.truncated = True
            return
        # A deliberate snapshot can omit payload without affecting header diagnostics.
        closed = flow.observe(stamp, source, size, False, flags)
        self.active[key] = flow, opened, clock
        if closed:
            self.close(key, flow.close_reason)

    def snapshot(self, pcap, handle):
        counters = (c.c_uint * 16)()
        drops = counters[1] if pcap.pcap_stats(handle, c.byref(counters)) == 0 else None
        return {
            "packets_observed": self.packets,
            "flows_extracted": self.completed,
            "active_flows": len(self.active),
            "incomplete_flows": self.incomplete,
            "unsupported_packets": self.unsupported,
            "processing_errors": self.errors,
            "flow_capacity_drops": self.capacity_drops,
            "snapshot_truncations": self.snap_truncated,
            "kernel_drops": drops,
            "flows": list(reversed(self.recent)),
        }


def emit(**data):
    print(json.dumps(data, separators=(",", ":")), flush=True)


def run(interface, expression, idle, active, duration, batch):
    with capture(interface, expression) as (pcap, handle, link):
        flows = Flows(idle, active)
        start = last = time.monotonic_ns()
        deadline = start + duration * NANOSECONDS
        emit(
            status="running", link=LINK_TYPES[link], stats=flows.snapshot(pcap, handle)
        )
        header, data = c.POINTER(PacketHeader)(), c.c_void_p()
        while True:
            now = time.monotonic_ns()
            # EOF also stops the worker if its parent is terminated.
            if now >= deadline or select.select([sys.stdin], [], [], 0)[0]:
                flows.expire(now, stopping=True)
                emit(status="stopped", stats=flows.snapshot(pcap, handle))
                return
            for _ in range(batch):
                result = pcap.pcap_next_ex(handle, c.byref(header), c.byref(data))
                if result < 0:
                    raise CaptureError("capture_disconnected")
                if result == 0:
                    break
                packet = header.contents
                if packet.captured > min(SNAPLEN, packet.original):
                    flows.errors += 1
                    continue
                flows.observe(
                    c.string_at(data, packet.captured),
                    packet.original,
                    packet.seconds * NANOSECONDS + packet.microseconds * 1_000,
                    time.monotonic_ns(),
                    link,
                )
            if now - last >= NANOSECONDS:
                flows.expire(now)
                emit(status="running", stats=flows.snapshot(pcap, handle))
                last = now
            time.sleep(0.02)


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (160 * 1024 * 1024,) * 2)
    interface, expression, idle, active, duration, batch = sys.argv[1:]
    try:
        run(interface, expression, int(idle), int(active), int(duration), int(batch))
    except CaptureError as exc:
        emit(status="failed", reason=str(exc))
    except (OSError, AttributeError):
        emit(status="failed", reason="collector_unavailable")


if __name__ == "__main__":
    main()
