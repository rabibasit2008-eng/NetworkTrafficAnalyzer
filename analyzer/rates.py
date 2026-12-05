"""Track per-host and total packet/byte rates over a rolling window (D3).

This module only measures rates; detectors.py compares them to the thresholds
in Config. Time always comes from packet timestamps, never the wall clock.
"""

from collections import deque

from analyzer.config import DEFAULT_CONFIG, Config
from analyzer.models import ParsedPacket


class RateTracker:
    """Rolling packet and byte rate tracker per source IP and overall."""

    def __init__(self, config: Config = DEFAULT_CONFIG):
        self._config = config
        self._window = config.rate_window
        self._events: deque[tuple[float, str, int, ParsedPacket]] = deque()
        self._packets: dict[str, int] = {}
        self._bytes: dict[str, int] = {}
        self._total_packets: int = 0
        self._total_bytes: int = 0
        self._latest: float = float("-inf")

    def update(self, pkt: ParsedPacket) -> None:
        """Record one packet and evict events outside the rolling window."""
        self.advance(pkt.timestamp)
        if pkt.timestamp < self._latest - self._window:
            return

        event = (pkt.timestamp, pkt.src_ip, pkt.size, pkt)
        if not self._events or pkt.timestamp >= self._events[-1][0]:
            self._events.append(event)
        else:
            tail: list[tuple[float, str, int, ParsedPacket]] = []
            while self._events and self._events[-1][0] > pkt.timestamp:
                tail.append(self._events.pop())
            self._events.append(event)
            self._events.extend(reversed(tail))

        self._packets[pkt.src_ip] = self._packets.get(pkt.src_ip, 0) + 1
        self._bytes[pkt.src_ip] = self._bytes.get(pkt.src_ip, 0) + pkt.size
        self._total_packets += 1
        self._total_bytes += pkt.size

    def advance(self, now: float) -> None:
        """Move current time forward and drop expired events."""
        self._latest = max(self._latest, now)
        cutoff = self._latest - self._window
        while self._events and self._events[0][0] < cutoff:
            _, src_ip, size, _ = self._events.popleft()
            self._total_packets -= 1
            self._total_bytes -= size
            remaining_pkts = self._packets[src_ip] - 1
            if remaining_pkts:
                self._packets[src_ip] = remaining_pkts
                self._bytes[src_ip] -= size
            else:
                del self._packets[src_ip]
                del self._bytes[src_ip]

    def packet_count(self, src_ip: str, now: float | None = None) -> int:
        """Packets sent by `src_ip` within `rate_window`."""
        if now is not None:
            self.advance(now)
        return self._packets.get(src_ip, 0)

    def byte_count(self, src_ip: str, now: float | None = None) -> int:
        """Bytes sent by `src_ip` within `rate_window`."""
        if now is not None:
            self.advance(now)
        return self._bytes.get(src_ip, 0)

    def packets_per_sec(self, src_ip: str, now: float | None = None) -> float:
        """Average packets/sec from `src_ip` over `rate_window`."""
        return self.packet_count(src_ip, now) / self._window

    def bytes_per_sec(self, src_ip: str, now: float | None = None) -> float:
        """Average bytes/sec from `src_ip` over `rate_window`."""
        return self.byte_count(src_ip, now) / self._window

    def total_packets_per_sec(self, now: float | None = None) -> float:
        """Average total packets/sec across all sources over `rate_window`."""
        if now is not None:
            self.advance(now)
        return self._total_packets / self._window

    def total_bytes_per_sec(self, now: float | None = None) -> float:
        """Average total bytes/sec across all sources over `rate_window`."""
        if now is not None:
            self.advance(now)
        return self._total_bytes / self._window

    def window_packets(self, src_ip: str, now: float | None = None) -> list[ParsedPacket]:
        """Packets sent by `src_ip` currently inside `rate_window`."""
        if now is not None:
            self.advance(now)
        return [pkt for _, ip, _, pkt in self._events if ip == src_ip]
