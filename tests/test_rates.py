import pytest

from analyzer.config import Config
from analyzer.models import ParsedPacket
from analyzer.rates import RateTracker

A, B = "10.0.0.1", "10.0.0.2"


def pkt(ts=0.0, src_ip=A, size=100, protocol="UDP"):
    return ParsedPacket(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=B,
        protocol=protocol,
        size=size,
        src_port=50000,
        dst_port=53,
    )


def test_per_host_packet_and_byte_rates():
    rt = RateTracker(Config(rate_window=5.0))
    for i in range(10):
        rt.update(pkt(ts=i * 0.1, size=500))
    rt.update(pkt(ts=0.95, src_ip=B, size=200))

    assert rt.packet_count(A) == 10
    assert rt.byte_count(A) == 5000
    assert rt.packets_per_sec(A) == pytest.approx(2.0)
    assert rt.bytes_per_sec(A) == pytest.approx(1000.0)
    assert rt.packet_count(B) == 1
    assert rt.total_packets_per_sec() == pytest.approx(11 / 5.0)
    assert rt.total_bytes_per_sec() == pytest.approx(5200 / 5.0)


@pytest.mark.parametrize("now, expected", [(5.0, 1), (5.01, 0)])
def test_rate_window_boundary_is_inclusive(now, expected):
    rt = RateTracker(Config(rate_window=5.0))
    rt.update(pkt(ts=0.0, size=100))
    assert rt.packet_count(A, now=now) == expected
    assert rt.byte_count(A, now=now) == expected * 100


def test_out_of_order_packets_are_handled_correctly():
    rt = RateTracker(Config(rate_window=5.0))
    rt.update(pkt(ts=10.0, size=100))
    rt.update(pkt(ts=3.0, size=500))   # already expired at t=10
    rt.update(pkt(ts=8.0, size=200))   # within window [5.0, 10.0]

    assert rt.packet_count(A) == 2
    assert rt.byte_count(A) == 300

    rt.advance(13.5)  # cutoff = 8.5 -> t=8.0 expires, t=10.0 stays
    assert rt.packet_count(A) == 1
    assert rt.byte_count(A) == 100


def test_spoofed_flood_keeps_rate_state_bounded():
    rt = RateTracker(Config(rate_window=5.0))
    for i in range(10_000):
        ip = f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}"
        rt.update(pkt(ts=i * 0.001, src_ip=ip, size=64))
    assert len(rt._packets) <= 5_100
    assert len(rt._bytes) <= 5_100
