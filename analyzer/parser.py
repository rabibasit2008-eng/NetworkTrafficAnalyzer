"""Turn raw Scapy packets into ParsedPacket objects.

This is the only module that knows about Scapy. Everything after it works
with plain ParsedPacket objects.

Public function:
    parse_packet(pkt) -> ParsedPacket | None

It returns None (and never raises) for anything the analyzer cannot use:
non-IPv4 traffic, malformed packets, or input that is not a packet at all.
"""

import logging

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import NoPayload, Packet

from analyzer.models import ParsedPacket

logger = logging.getLogger(__name__)

# (protocol, port) -> service name. A packet matches if EITHER of its ports
# is listed, so replies from a server (source port 443) are labelled too.
_SERVICES = {
    ("TCP", 22): "SSH",
    ("TCP", 53): "DNS",
    ("UDP", 53): "DNS",
    ("TCP", 80): "HTTP",
    ("TCP", 443): "HTTPS",
}

# ICMP types that carry an echo identifier: 0 = echo reply, 8 = echo request.
_ICMP_ECHO_TYPES = (0, 8)


def parse_packet(pkt) -> ParsedPacket | None:
    """Convert one Scapy packet to a ParsedPacket, or None if unusable."""
    try:
        return _parse(pkt)
    except Exception as exc:  # Scapy can raise many error types on bad data
        logger.debug("Skipping malformed packet: %r", exc)
        return None


def _find_outer_ipv4(pkt: Packet) -> IP | None:
    """Return the outermost IPv4 layer, ignoring IPv4 embedded inside IPv6."""
    layer: Packet | None = pkt
    while layer is not None and not isinstance(layer, NoPayload):
        if isinstance(layer, IP):
            return layer
        if isinstance(layer, IPv6):
            return None
        layer = layer.payload if isinstance(layer.payload, Packet) else None
    return None


def _parse(pkt) -> ParsedPacket | None:
    if not isinstance(pkt, Packet):
        return None

    ip = _find_outer_ipv4(pkt)
    if ip is None or ip.version != 4:
        return None  # not IPv4 (ARP, IPv6, ...)

    if ip.ihl is not None and ip.ihl < 5:
        return None
    header_len = int(ip.ihl) * 4 if ip.ihl is not None else 20
    captured_ip_len = len(ip)
    if captured_ip_len < header_len:
        return None

    timestamp = float(pkt.time)

    # Size = IP total length. This leaves out the Ethernet header and any
    # Ethernet padding, so pcap and live capture agree. Some capture setups
    # (checksum/segmentation offload) record a length of 0, so fall back to
    # the number of IP bytes actually captured.
    if ip.len:
        total_len = int(ip.len)
        if total_len < header_len:
            return None
        size = total_len
    else:
        size = captured_ip_len

    # Look only at the layer directly inside the IP header. Using
    # pkt.haslayer(TCP) would be wrong: an ICMP error message contains a
    # copy of the original packet, and that copy would match as TCP.
    # Non-first IPv4 fragments (frag != 0) do not start with an L4 header.
    is_first_fragment = int(ip.frag or 0) == 0
    l4 = ip.payload if is_first_fragment else None

    protocol = "OTHER"
    src_port = dst_port = None
    tcp_flags = None
    icmp_type = icmp_code = icmp_id = None

    if isinstance(l4, TCP):
        protocol = "TCP"
        src_port, dst_port = int(l4.sport), int(l4.dport)
        tcp_flags = str(l4.flags)
    elif isinstance(l4, UDP):
        protocol = "UDP"
        src_port, dst_port = int(l4.sport), int(l4.dport)
    elif isinstance(l4, ICMP):
        protocol = "ICMP"
        icmp_type, icmp_code = int(l4.type), int(l4.code)
        if icmp_type in _ICMP_ECHO_TYPES:
            icmp_id = int(l4.id)

    return ParsedPacket(
        timestamp=timestamp,
        src_ip=str(ip.src),
        dst_ip=str(ip.dst),
        protocol=protocol,
        size=size,
        src_port=src_port,
        dst_port=dst_port,
        tcp_flags=tcp_flags,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        icmp_id=icmp_id,
        service=_find_service(protocol, src_port, dst_port),
    )


def _find_service(protocol, src_port, dst_port) -> str | None:
    """Name the service for a TCP/UDP packet, or None if unknown."""
    return _SERVICES.get((protocol, dst_port)) or _SERVICES.get((protocol, src_port))