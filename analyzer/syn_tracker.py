"""Track SYN attempts and the RST replies that answer them.

This module only counts. It never decides what is an attack; the detectors
compare these counts to the thresholds in Config.

    syn_count(ip)   SYNs sent by ip in the last syn_burst_window seconds (D1)
    rst_count(ip)   SYNs from ip that were answered by a RST in the last
                    rst_window seconds (D2)

How a RST is matched: a SYN from A:pa to B:pb is "pending". A RST from B:pb
to A:pa while it is pending counts as one answered SYN for A. A pending SYN
is forgotten after syn_pending_timeout seconds, or as soon as B answers with
a SYN+ACK (the port is open, so a later RST is a normal connection reset,
not a rejected attempt).

Notes:
  * Every SYN packet counts toward syn_count, including retransmissions.
  * A window includes its boundary: an event exactly `window` seconds old
    still counts.
  * Time comes from packet timestamps, never the wall clock. Any packet
    (even a non-TCP one) moves time forward and clears out old state.
"""

from collections import OrderedDict, deque

from analyzer.config import DEFAULT_CONFIG, Config
from analyzer.models import ParsedPacket


class _SlidingWindowCounter:
    """Counts events per key over the last `window` seconds.

    Old events are dropped as time advances, so memory stays proportional to
    the traffic in one window, even if every event has a different key
    (for example, spoofed source addresses).
    """

    def __init__(self, window: float):
        self._window = window
        self._events: deque = deque()   # (timestamp, key), oldest first
        self._counts: dict = {}
        self._latest = float("-inf")    # newest time seen; never goes backwards

    def add(self, key, timestamp: float, item=None) -> None:
        self.advance(timestamp)
        if timestamp < self._latest - self._window:
            return
        entry = (timestamp, key, item)
        if not self._events or timestamp >= self._events[-1][0]:
            self._events.append(entry)
        else:
            tail = []
            while self._events and self._events[-1][0] > timestamp:
                tail.append(self._events.pop())
            self._events.append(entry)
            self._events.extend(reversed(tail))
        self._counts[key] = self._counts.get(key, 0) + 1

    def advance(self, now: float) -> None:
        self._latest = max(self._latest, now)
        cutoff = self._latest - self._window
        while self._events and self._events[0][0] < cutoff:
            _, key, _ = self._events.popleft()
            remaining = self._counts[key] - 1
            if remaining:
                self._counts[key] = remaining
            else:
                del self._counts[key]

    def count(self, key, now: float | None = None) -> int:
        if now is not None:
            self.advance(now)
        return self._counts.get(key, 0)

    def items(self, key, now: float | None = None) -> list:
        if now is not None:
            self.advance(now)
        return [item for _, k, item in self._events if k == key and item is not None]


class SynTracker:
    """Feed every ParsedPacket to update(); query the counts at any time."""

    def __init__(self, config: Config = DEFAULT_CONFIG):
        self._config = config
        self._syns = _SlidingWindowCounter(config.syn_burst_window)
        self._rsts = _SlidingWindowCounter(config.rst_window)
        # (src_ip, src_port, dst_ip, dst_port) -> time of the SYN, oldest first.
        self._pending: OrderedDict = OrderedDict()
        self._latest = float("-inf")

    @property
    def pending_count(self) -> int:
        """SYNs still waiting for a reply."""
        return len(self._pending)

    def syn_count(self, src_ip: str, now: float | None = None) -> int:
        """SYNs sent by src_ip within syn_burst_window. now=None means the
        newest packet time seen so far."""
        return self._syns.count(src_ip, now)

    def rst_count(self, src_ip: str, now: float | None = None) -> int:
        """SYNs from src_ip answered by RST within rst_window."""
        return self._rsts.count(src_ip, now)

    def syn_packets(self, src_ip: str, now: float | None = None) -> list[ParsedPacket]:
        """SYN packets from src_ip currently inside syn_burst_window."""
        return self._syns.items(src_ip, now)

    def rst_packets(self, src_ip: str, now: float | None = None) -> list[ParsedPacket]:
        """RST reply packets answering src_ip's SYNs inside rst_window."""
        return self._rsts.items(src_ip, now)

    def update(self, pkt: ParsedPacket) -> None:
        # Time moves forward on every packet, whatever its protocol.
        self._latest = max(self._latest, pkt.timestamp)
        self._syns.advance(pkt.timestamp)
        self._rsts.advance(pkt.timestamp)
        self._expire_pending(self._latest)

        if pkt.protocol != "TCP" or pkt.tcp_flags is None:
            return
        if pkt.is_rst:
            self._on_rst(pkt)
        elif pkt.is_syn:
            self._on_syn(pkt)
        elif "S" in pkt.tcp_flags:      # S without being a SYN means SYN+ACK
            self._on_syn_ack(pkt)

    def _on_syn(self, pkt: ParsedPacket) -> None:
        self._syns.add(pkt.src_ip, pkt.timestamp, pkt)
        if self._latest - pkt.timestamp > self._config.syn_pending_timeout:
            return
        key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
        ts = max(self._pending.get(key, float("-inf")), pkt.timestamp)
        if not self._pending:
            self._pending[key] = ts
            return
        last_key = next(reversed(self._pending))
        if last_key == key:
            self._pending[key] = ts
            return
        if ts >= self._pending[last_key]:
            self._pending[key] = ts
            self._pending.move_to_end(key)  # a retransmit restarts the timeout
            return
        self._pending.pop(key, None)
        tail = []
        while self._pending:
            last_k = next(reversed(self._pending))
            if self._pending[last_k] <= ts:
                break
            tail.append(self._pending.popitem(last=True))
        self._pending[key] = ts
        for k, prev_ts in reversed(tail):
            self._pending[k] = prev_ts

    def _on_rst(self, pkt: ParsedPacket) -> None:
        # The RST travels the other way, so swap source and destination.
        key = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
        if self._pending.pop(key, None) is not None:
            self._rsts.add(pkt.dst_ip, pkt.timestamp, pkt)  # dst_ip sent the SYN

    def _on_syn_ack(self, pkt: ParsedPacket) -> None:
        key = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
        self._pending.pop(key, None)

    def _expire_pending(self, now: float) -> None:
        timeout = self._config.syn_pending_timeout
        while self._pending:
            key = next(iter(self._pending))
            if now - self._pending[key] <= timeout:
                break
            del self._pending[key]