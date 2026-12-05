"""Shared data structures used by all analyzer modules."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ParsedPacket:
    """One IPv4 packet reduced to the fields the analyzer needs.

    Created by parser.py. Read (never modified) by every other module.
    frozen=True means a packet cannot be changed after creation, so one
    module cannot accidentally alter data another module is using.
    """

    timestamp: float                # seconds since 1970, taken from the capture
    src_ip: str
    dst_ip: str
    protocol: str                   # "TCP", "UDP", "ICMP" or "OTHER"
    size: int                       # packet size in bytes (defined in parser.py)
    src_port: int | None = None     # TCP/UDP only
    dst_port: int | None = None     # TCP/UDP only
    tcp_flags: str | None = None    # TCP only, e.g. "S", "SA", "R", "FA"
    icmp_type: int | None = None    # ICMP only (8 = echo request, 0 = echo reply)
    icmp_code: int | None = None    # ICMP only
    icmp_id: int | None = None      # ICMP echo only, used to group ICMP flows
    service: str | None = None      # "DNS", "HTTP", "HTTPS", "SSH" or None

    @property
    def is_syn(self) -> bool:
        """True for a new connection attempt: SYN set, ACK not set."""
        return (
            self.tcp_flags is not None
            and "S" in self.tcp_flags
            and "A" not in self.tcp_flags
        )

    @property
    def is_rst(self) -> bool:
        """True if the RST flag is set (RST or RST+ACK)."""
        return self.tcp_flags is not None and "R" in self.tcp_flags

    @property
    def is_fin(self) -> bool:
        """True if the FIN flag is set (FIN or FIN+ACK)."""
        return self.tcp_flags is not None and "F" in self.tcp_flags


def packet_evidence_dict(pkt: ParsedPacket) -> dict:
    """Compact summary of a ParsedPacket for alert evidence storage."""
    return {
        "timestamp": pkt.timestamp,
        "src_ip": pkt.src_ip,
        "dst_ip": pkt.dst_ip,
        "protocol": pkt.protocol,
        "src_port": pkt.src_port,
        "dst_port": pkt.dst_port,
        "tcp_flags": pkt.tcp_flags,
        "size": pkt.size,
    }


@dataclass(frozen=True)
class Alert:
    """One detection episode produced by detectors.py with human explanation."""

    rule_id: str                    # "D1", "D2", or "D3"
    alert_type: str                 # e.g. "SYN_BURST", "RST_FLOOD", "HIGH_TRAFFIC_RATE"
    severity: str                   # "MEDIUM", "HIGH", "CRITICAL"
    src_ip: str
    timestamp: float
    summary: str
    explanation: str
    evidence: dict = field(default_factory=dict)
    dst_ip: str | None = None
    episode_key: str | None = None
    end_time: float | None = None
    write_time: float | None = None
    limit_value: float = 0.0
    observed_value: float = 0.0
    total_packets: int = 0
    distinct_ports: int = 0
    distinct_hosts: int = 0
    status: str = "OPEN"
    evidence_packets: tuple[dict, ...] = ()