import random

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from analyzer.models import ParsedPacket
from analyzer.parser import parse_packet


def roundtrip(pkt):
    """Turn a built packet into bytes and parse it back, like a real capture."""
    return type(pkt)(bytes(pkt))


def tcp(flags="S", sport=40000, dport=8080, src="10.0.0.1", dst="10.0.0.2"):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)


# ---------- TCP ----------

def test_tcp_syn_fields():
    result = parse_packet(roundtrip(tcp("S")))
    assert isinstance(result, ParsedPacket)
    assert result.src_ip == "10.0.0.1"
    assert result.dst_ip == "10.0.0.2"
    assert result.protocol == "TCP"
    assert result.src_port == 40000
    assert result.dst_port == 8080
    assert result.tcp_flags == "S"
    assert result.is_syn
    assert result.service is None
    assert result.icmp_type is None and result.icmp_id is None


@pytest.mark.parametrize("flags", ["S", "SA", "R", "RA", "F", "FA", "A", "PA"])
def test_tcp_flags_are_kept_as_letters(flags):
    assert parse_packet(roundtrip(tcp(flags))).tcp_flags == flags


def test_ethernet_frame_parses_same_as_bare_ip():
    bare = parse_packet(roundtrip(tcp("S")))
    framed = parse_packet(roundtrip(Ether() / tcp("S")))
    assert framed.src_ip == bare.src_ip
    assert framed.dst_port == bare.dst_port
    assert framed.size == bare.size


# ---------- UDP and services ----------

def test_udp_dns_query():
    pkt = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=50000, dport=53)
    result = parse_packet(roundtrip(pkt))
    assert result.protocol == "UDP"
    assert result.dst_port == 53
    assert result.tcp_flags is None
    assert result.service == "DNS"


@pytest.mark.parametrize(
    "layer4, dport, expected",
    [
        (TCP, 22, "SSH"),
        (TCP, 80, "HTTP"),
        (TCP, 443, "HTTPS"),
        (TCP, 53, "DNS"),
        (UDP, 53, "DNS"),
        (TCP, 8080, None),
        (UDP, 80, None),
        (UDP, 443, None),
    ],
)
def test_service_detection(layer4, dport, expected):
    pkt = IP() / layer4(sport=50000, dport=dport)
    assert parse_packet(roundtrip(pkt)).service == expected


def test_service_is_found_on_the_source_port_for_server_replies():
    pkt = IP() / TCP(sport=443, dport=51000, flags="SA")
    assert parse_packet(roundtrip(pkt)).service == "HTTPS"


# ---------- ICMP ----------

def test_icmp_echo_request_has_id():
    pkt = IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8, code=0, id=0x1234, seq=1)
    result = parse_packet(roundtrip(pkt))
    assert result.protocol == "ICMP"
    assert (result.icmp_type, result.icmp_code, result.icmp_id) == (8, 0, 0x1234)
    assert result.src_port is None and result.dst_port is None


def test_icmp_echo_reply_has_id():
    pkt = IP() / ICMP(type=0, code=0, id=77, seq=1)
    assert parse_packet(roundtrip(pkt)).icmp_id == 77


def test_icmp_non_echo_has_no_id():
    pkt = IP() / ICMP(type=3, code=1)
    result = parse_packet(roundtrip(pkt))
    assert result.icmp_type == 3
    assert result.icmp_id is None


def test_icmp_error_with_embedded_tcp_is_still_icmp():
    inner = IP(src="10.0.0.1", dst="10.0.0.9") / TCP(sport=40000, dport=80)
    pkt = IP(src="10.0.0.254", dst="10.0.0.1") / ICMP(type=3, code=3) / inner
    result = parse_packet(roundtrip(pkt))
    assert result.protocol == "ICMP"
    assert result.src_ip == "10.0.0.254"
    assert result.src_port is None and result.tcp_flags is None


# ---------- other IPv4 traffic ----------

def test_unknown_ip_protocol_is_other():
    result = parse_packet(roundtrip(IP(proto=47) / Raw(b"payload")))
    assert result.protocol == "OTHER"
    assert result.src_port is None and result.tcp_flags is None


def test_non_first_fragment_is_other_not_tcp():
    pkt = IP(proto=6, frag=10) / Raw(b"x" * 20)
    result = parse_packet(roundtrip(pkt))
    assert result.protocol == "OTHER"
    assert result.src_port is None


def test_unbuilt_non_first_fragment_with_tcp_layer_is_still_other():
    pkt = IP(proto=6, frag=10) / TCP(sport=1234, dport=80)
    result = parse_packet(pkt)
    assert result.protocol == "OTHER"
    assert result.src_port is None and result.tcp_flags is None


# ---------- packets we must reject ----------

def test_arp_is_ignored():
    assert parse_packet(Ether() / ARP()) is None


def test_ipv6_is_ignored():
    assert parse_packet(IPv6() / TCP()) is None


def test_ipv6_wrapping_ipv4_is_ignored():
    assert parse_packet(Ether() / IPv6() / IP() / TCP()) is None


def test_malformed_ip_version_or_header_length_returns_none():
    bad_ver = IP(b"\x60" + bytes(IP() / TCP())[1:])
    assert parse_packet(bad_ver) is None
    assert parse_packet(IP(ihl=3) / TCP()) is None
    assert parse_packet(IP(len=5) / TCP()) is None


@pytest.mark.parametrize("junk", [None, b"abc", "text", 42, [], {}])
def test_non_packet_input_returns_none(junk):
    assert parse_packet(junk) is None


# ---------- timestamp and size ----------

def test_timestamp_comes_from_the_packet():
    pkt = roundtrip(tcp())
    pkt.time = 100.5
    result = parse_packet(pkt)
    assert result.timestamp == 100.5
    assert isinstance(result.timestamp, float)


def test_size_is_ip_total_length():
    pkt = IP() / TCP() / Raw(b"x" * 100)  # 20 + 20 + 100
    assert parse_packet(roundtrip(pkt)).size == 140


def test_size_excludes_ethernet_header_and_padding():
    raw = bytes(Ether() / IP() / TCP()) + b"\x00" * 6  # IP total length is 40
    assert parse_packet(Ether(raw)).size == 40


def test_size_falls_back_when_ip_length_is_zero():
    raw = bytearray(bytes(IP() / TCP() / Raw(b"x" * 100)))
    raw[2:4] = b"\x00\x00"  # what checksum/segmentation offload can record
    assert parse_packet(IP(bytes(raw))).size == 140


def test_size_of_an_unbuilt_packet():
    assert parse_packet(IP() / TCP()).size == 40


# ---------- malformed data must never crash ----------

def test_truncated_tcp_header_does_not_crash():
    raw = bytes(IP() / TCP())[:30]  # cut inside the TCP header
    result = parse_packet(IP(raw))
    assert result is None or isinstance(result, ParsedPacket)


def test_random_garbage_never_raises():
    rng = random.Random(1234)
    built = 0
    for _ in range(300):
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        for cls in (Ether, IP):
            try:
                pkt = cls(data)
            except Exception:
                continue  # Scapy itself refused the bytes; parse_packet never sees them
            built += 1
            result = parse_packet(pkt)
            assert result is None or isinstance(result, ParsedPacket)
    assert built > 100  # make sure the loop really exercised parse_packet