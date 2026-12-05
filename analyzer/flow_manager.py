"""Group packets into flows and keep per-flow statistics.

A flow is one conversation between two endpoints. Both directions belong to
the same flow, so a SYN and its RST reply are counted together.

Flow identity:
    TCP / UDP       protocol + the two (ip, port) endpoints
    ICMP echo       protocol + the two IPs + the ICMP identifier
    anything else   protocol + the two IPs

Public API:
    FlowManager(config).update(pkt) -> Flow     record one packet
    FlowManager.expire_idle(now)    -> [Flow]   remove and return finished flows
    FlowManager.active_flows        -> [Flow]   flows currently tracked

Time always comes from packet timestamps (never the wall clock), so a PCAP
replayed in a few seconds behaves the same as live capture.
"""

from collections import OrderedDict
from dataclasses import dataclass, field

from analyzer.config import DEFAULT_CONFIG, Config
from analyzer.models import ParsedPacket


def make_flow_key(pkt: ParsedPacket) -> tuple:
    """Direction-independent key: A->B and B->A produce the same key."""
    if pkt.protocol in ("TCP", "UDP"):
        a = (pkt.src_ip, pkt.src_port)
        b = (pkt.dst_ip, pkt.dst_port)
        ordered = sorted(
            (a, b),
            key=lambda ep: (ep[0], -1 if ep[1] is None else ep[1]),
        )
        return (pkt.protocol, *ordered)
    ips = tuple(sorted((pkt.src_ip, pkt.dst_ip)))
    if pkt.protocol == "ICMP":
        if pkt.icmp_id is not None:
            return ("ICMP", *ips, pkt.icmp_id)
        return ("ICMP", *ips, ("type", pkt.icmp_type))
    return (pkt.protocol, *ips)


@dataclass
class Flow:
    """Running statistics for one conversation.

    "forward" means the direction of the first packet seen (initiator to
    responder); "reverse" is the reply direction.
    """

    key: tuple
    protocol: str
    initiator_ip: str
    initiator_port: int | None
    responder_ip: str
    responder_port: int | None
    service: str | None
    start_time: float
    last_seen: float

    packets_forward: int = 0
    packets_reverse: int = 0
    bytes_forward: int = 0
    bytes_reverse: int = 0

    # TCP only: which connection events have happened on this flow.
    syn_seen: bool = False          # initiator sent SYN
    syn_ack_seen: bool = False      # responder answered SYN+ACK
    rst_seen: bool = False
    fin_seen: bool = False
    flags_seen: set = field(default_factory=set)

    @property
    def packets(self) -> int:
        return self.packets_forward + self.packets_reverse

    @property
    def bytes(self) -> int:
        return self.bytes_forward + self.bytes_reverse

    @property
    def duration(self) -> float:
        return self.last_seen - self.start_time

    @property
    def closed(self) -> bool:
        """TCP flow that has ended with a RST or FIN."""
        return self.rst_seen or self.fin_seen

    @property
    def state(self) -> str:
        """Short human-readable TCP state, used later in explanations."""
        if self.protocol != "TCP":
            return "n/a"
        if self.rst_seen:
            return "RESET"
        if self.fin_seen:
            return "CLOSED"
        if self.syn_ack_seen:
            return "ESTABLISHED"
        if self.syn_seen:
            return "SYN_SENT"
        return "OTHER"  # capture started mid-connection

    def _add(self, pkt: ParsedPacket) -> None:
        forward = (pkt.src_ip, pkt.src_port) == (self.initiator_ip, self.initiator_port)
        if forward:
            self.packets_forward += 1
            self.bytes_forward += pkt.size
        else:
            self.packets_reverse += 1
            self.bytes_reverse += pkt.size

        # Captures are not always perfectly ordered, so never move backwards.
        self.last_seen = max(self.last_seen, pkt.timestamp)

        if pkt.protocol == "TCP" and pkt.tcp_flags:
            self.flags_seen.update(pkt.tcp_flags)
            if pkt.is_syn and not pkt.is_rst and forward:
                self.syn_seen = True
            if (
                "S" in pkt.tcp_flags
                and "A" in pkt.tcp_flags
                and not pkt.is_rst
                and not forward
            ):
                self.syn_ack_seen = True
            if pkt.is_rst:
                self.rst_seen = True
            if pkt.is_fin:
                self.fin_seen = True


class FlowManager:
    """Keeps the table of active flows."""

    def __init__(self, config: Config = DEFAULT_CONFIG):
        self._config = config
        # Ordered by last activity: least recently active first.
        self._flows: "OrderedDict[tuple, Flow]" = OrderedDict()

    def __len__(self) -> int:
        return len(self._flows)

    def get(self, key: tuple) -> Flow | None:
        """Return the active flow for `key`, or None if not present."""
        return self._flows.get(key)

    @property
    def active_flows(self) -> list[Flow]:
        return list(self._flows.values())

    def update(self, pkt: ParsedPacket) -> Flow:
        """Record one packet and return the flow it belongs to."""
        key = make_flow_key(pkt)
        flow = self._flows.get(key)

        if flow is not None and self._should_restart(flow, pkt):
            # Same addresses and ports reused for a brand new connection.
            del self._flows[key]
            flow = None

        is_new = flow is None
        if is_new:
            flow = Flow(
                key=key,
                protocol=pkt.protocol,
                initiator_ip=pkt.src_ip,
                initiator_port=pkt.src_port,
                responder_ip=pkt.dst_ip,
                responder_port=pkt.dst_port,
                service=pkt.service,
                start_time=pkt.timestamp,
                last_seen=pkt.timestamp,
            )
            flow._add(pkt)
            self._position_flow(key, flow)
            self._enforce_max_flows()
        else:
            prev_last_seen = flow.last_seen
            flow._add(pkt)
            if flow.last_seen > prev_last_seen:
                self._position_flow(key, flow)

        return flow

    def _position_flow(self, key: tuple, flow: Flow) -> None:
        """Keep `self._flows` ordered by `last_seen` ascending."""
        if not self._flows:
            self._flows[key] = flow
            return
        last_key = next(reversed(self._flows))
        if last_key == key:
            return
        if flow.last_seen >= self._flows[last_key].last_seen:
            self._flows[key] = flow
            self._flows.move_to_end(key)
            return
        self._flows.pop(key, None)
        tail: list[tuple[tuple, Flow]] = []
        while self._flows:
            last_k = next(reversed(self._flows))
            if self._flows[last_k].last_seen <= flow.last_seen:
                break
            tail.append(self._flows.popitem(last=True))
        self._flows[key] = flow
        for k, f in reversed(tail):
            self._flows[k] = f

    def expire_idle(self, now: float) -> list[Flow]:
        """Remove and return flows with no packets for flow_idle_timeout."""
        cutoff = now - self._config.flow_idle_timeout
        expired = []
        # Least recently active first, so stop at the first live flow.
        # (Badly out-of-order timestamps can make this approximate; max_flows
        # still bounds memory.)
        while self._flows:
            key, flow = next(iter(self._flows.items()))
            if flow.last_seen >= cutoff:
                break
            del self._flows[key]
            expired.append(flow)
        return expired

    @staticmethod
    def _should_restart(flow: Flow, pkt: ParsedPacket) -> bool:
        """A new SYN from the original initiator on a finished TCP flow."""
        return (
            flow.protocol == "TCP"
            and flow.closed
            and pkt.is_syn
            and not pkt.is_rst
            and pkt.src_ip == flow.initiator_ip
            and pkt.src_port == flow.initiator_port
        )

    def _enforce_max_flows(self) -> None:
        """Bound memory: a SYN flood with spoofed sources creates endless flows."""
        while len(self._flows) > self._config.max_flows:
            self._flows.popitem(last=False)  # drop least recently active