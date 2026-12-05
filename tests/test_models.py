import dataclasses

import pytest

from analyzer.models import ParsedPacket


def make_packet(**overrides):
    """Build a ParsedPacket with sensible defaults; override what you need."""
    fields = dict(
        timestamp=1.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol="TCP",
        size=60,
    )
    fields.update(overrides)
    return ParsedPacket(**fields)


def test_optional_fields_default_to_none():
    pkt = make_packet()
    assert pkt.src_port is None
    assert pkt.dst_port is None
    assert pkt.tcp_flags is None
    assert pkt.icmp_type is None
    assert pkt.icmp_code is None
    assert pkt.icmp_id is None
    assert pkt.service is None


def test_plain_syn_is_syn():
    assert make_packet(tcp_flags="S").is_syn is True


def test_syn_ack_is_not_syn():
    assert make_packet(tcp_flags="SA").is_syn is False


def test_syn_with_ecn_flags_is_still_syn():
    assert make_packet(tcp_flags="SEC").is_syn is True


def test_rst_and_rst_ack_are_rst():
    assert make_packet(tcp_flags="R").is_rst is True
    assert make_packet(tcp_flags="RA").is_rst is True


def test_fin_and_fin_ack_are_fin():
    assert make_packet(tcp_flags="F").is_fin is True
    assert make_packet(tcp_flags="FA").is_fin is True


def test_ack_only_is_nothing_special():
    pkt = make_packet(tcp_flags="A")
    assert not pkt.is_syn and not pkt.is_rst and not pkt.is_fin


def test_non_tcp_packet_has_no_flag_properties():
    pkt = make_packet(protocol="UDP", tcp_flags=None)
    assert not pkt.is_syn and not pkt.is_rst and not pkt.is_fin


def test_packet_cannot_be_modified():
    pkt = make_packet()
    with pytest.raises(dataclasses.FrozenInstanceError):
        pkt.size = 999