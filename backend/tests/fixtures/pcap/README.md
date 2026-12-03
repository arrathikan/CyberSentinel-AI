# Public packet capture fixtures

`reference.pcap` is the 190-byte [PcapPlusPlus one_tcp_rst capture](https://github.com/seladb/PcapPlusPlus/blob/c1a2161538a086774762372514e019aef724c313/Tests/Pcap%2B%2BTest/PcapExamples/one_tcp_rst.pcap).
The upstream project publishes it under [The Unlicense](https://github.com/seladb/PcapPlusPlus/blob/c1a2161538a086774762372514e019aef724c313/LICENSE).
It contains two Ethernet TCP frames with zero TCP payload. `reference.pcapng` wraps
the same frame bytes and capture timestamps in one Ethernet Interface Description
Block and two Enhanced Packet Blocks, with microsecond resolution.

Independent reference from macOS tcpdump and the capture record lengths:

| Capture timestamp (Unix seconds) | Ports | Original frame length |
| --- | --- | ---: |
| 1663807554.585086 | 45264 → 20000 | 74 bytes |
| 1663807554.585435 | 20000 → 45264 | 60 bytes |

The second packet carries TCP RST. The two timestamps are 349 microseconds apart.
The timeout tests adjust only the second captured record's timestamp to exercise
window boundaries. The original Ethernet frame bytes remain unchanged.

```zsh
tcpdump -nn -tt -v -r backend/tests/fixtures/pcap/reference.pcap
tcpdump -nn -tt -v -r backend/tests/fixtures/pcap/reference.pcapng
```
