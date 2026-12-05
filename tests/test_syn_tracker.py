import pytest

from analyzer.config import Config
from analyzer.models import ParsedPacket
from analyzer.syn_tracker import SynTracker

A, B, C = "10.0.0.1", "10.0.0.2", "10.0.0.3"


def pkt(**overrides):
    fields = dict(
        timestamp=0.0, src_ip=A, dst_ip=B, protocol="TCP", size=60,
        src_port=40000, dst_port=80, tcp_flags="S",
    )
    fields.update(overrides)
    return ParsedPacket(**fields)


def syn(ts=0.0, **overrides):
    return pkt(timestamp=ts, **overrides)


def reply(ts, flags, **overrides):
    """A packet from B back to A."""
    base = dict(src_ip=B, dst_ip=A, src_port=80, dst_port=40000)
    base.update(overrides)
    return pkt(timestamp=ts, tcp_flags=flags, **base)


# ---------- D1: counting SYNs ----------

def test_syn_count_is_per_source():
    t = SynTracker()
    for i in range(5):
        t.update(syn(i * 0.1, src_port=40000 + i))
    t.update(syn(0.6, src_ip=C))
    assert t.syn_count(A) == 5
    assert t.syn_count(C) == 1
    assert t.syn_count(B) == 0


def test_only_new_connection_attempts_count_as_syn():
    t = SynTracker()
    t.update(pkt(tcp_flags="A"))
    t.update(pkt(tcp_flags="SA"))
    t.update(pkt(tcp_flags="PA"))
    t.update(pkt(tcp_flags="F"))
    assert t.syn_count(A) == 0


def test_non_tcp_packets_are_ignored():
    t = SynTracker()
    t.update(pkt(protocol="UDP", tcp_flags=None))
    t.update(pkt(protocol="ICMP", tcp_flags=None, src_port=None, dst_port=None))
    assert t.syn_count(A) == 0 and t.pending_count == 0


def test_burst_of_30_syns_in_under_5_seconds_reaches_the_threshold():
    cfg = Config()
    t = SynTracker(cfg)
    for i in range(30):
        t.update(syn(i * 0.15, src_port=40000 + i))   # last one at 4.35 s
    assert t.syn_count(A) >= cfg.syn_burst_threshold


def test_slow_syns_never_pile_up():
    t = SynTracker()
    for i in range(30):
        t.update(syn(i * 1.0, src_port=40000 + i))    # one per second
    assert t.syn_count(A) == 6  # only the last 5 s window (t=25..29 plus edge)


@pytest.mark.parametrize("now, expected", [(5.0, 1), (5.01, 0)])
def test_window_boundary_is_inclusive(now, expected):
    t = SynTracker()
    t.update(syn(0.0))
    assert t.syn_count(A, now=now) == expected


def test_retransmitted_syn_counts_again_but_has_one_pending_entry():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(syn(1.0))
    assert t.syn_count(A) == 2
    assert t.pending_count == 1


def test_any_packet_moves_time_forward():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(pkt(timestamp=10.0, protocol="UDP", tcp_flags=None))
    assert t.syn_count(A) == 0
    assert t.pending_count == 0


def test_window_setting_is_respected():
    t = SynTracker(Config(syn_burst_window=1.0))
    t.update(syn(0.0))
    t.update(syn(2.0, src_port=40001))
    assert t.syn_count(A) == 1


# ---------- D2: RST replies ----------

def test_rst_to_a_pending_syn_counts_for_the_syn_sender():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(reply(0.1, "RA"))
    assert t.rst_count(A) == 1
    assert t.rst_count(B) == 0
    assert t.pending_count == 0


def test_plain_rst_without_ack_also_counts():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(reply(0.1, "R"))
    assert t.rst_count(A) == 1


def test_unsolicited_rst_is_not_counted():
    t = SynTracker()
    t.update(reply(0.0, "RA"))
    assert t.rst_count(A) == 0


def test_duplicate_rst_counts_once():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(reply(0.1, "RA"))
    t.update(reply(0.2, "RA"))
    assert t.rst_count(A) == 1


def test_rst_must_match_the_exact_ports_and_hosts():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(reply(0.1, "RA", src_port=81))          # wrong port
    t.update(reply(0.1, "RA", src_ip=C))             # wrong host
    t.update(reply(0.1, "RA", dst_port=40001))       # wrong source port
    assert t.rst_count(A) == 0
    assert t.pending_count == 1


@pytest.mark.parametrize("rst_time, expected", [(3.0, 1), (3.01, 0)])
def test_rst_must_arrive_before_the_pending_timeout(rst_time, expected):
    t = SynTracker()
    t.update(syn(0.0))
    t.update(reply(rst_time, "RA"))
    assert t.rst_count(A) == expected


def test_retransmitted_syn_restarts_the_timeout():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(syn(2.0))
    t.update(reply(4.5, "RA"))       # 2.5 s after the retransmit
    assert t.rst_count(A) == 1


def test_one_rst_answers_a_retransmitted_syn_only_once():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(syn(1.0))
    t.update(reply(1.1, "RA"))
    t.update(reply(1.2, "RA"))
    assert t.rst_count(A) == 1


def test_syn_ack_clears_pending_so_a_later_rst_is_not_a_rejection():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(reply(0.1, "SA"))
    assert t.pending_count == 0
    t.update(reply(0.5, "RA"))       # normal connection reset
    assert t.rst_count(A) == 0


def test_rejected_syns_from_many_ports_accumulate():
    cfg = Config()
    t = SynTracker(cfg)
    for i in range(cfg.rst_threshold):
        port = 1000 + i
        t.update(syn(i * 0.1, dst_port=port))
        t.update(reply(i * 0.1 + 0.01, "RA", src_port=port))
    assert t.rst_count(A) == cfg.rst_threshold


@pytest.mark.parametrize("now, expected", [(10.5, 1), (10.51, 0)])
def test_rst_window_boundary_is_inclusive(now, expected):
    t = SynTracker()
    t.update(syn(0.0))
    t.update(reply(0.5, "RA"))
    assert t.rst_count(A, now=now) == expected


def test_pending_timeout_setting_is_respected():
    t = SynTracker(Config(syn_pending_timeout=10.0))
    t.update(syn(0.0))
    t.update(reply(9.0, "RA"))
    assert t.rst_count(A) == 1


# ---------- cleanup / memory ----------

def test_pending_syns_are_forgotten_after_the_timeout():
    t = SynTracker()
    t.update(syn(0.0))
    t.update(pkt(timestamp=4.0, protocol="UDP", tcp_flags=None))
    assert t.pending_count == 0


def test_spoofed_flood_keeps_state_bounded():
    t = SynTracker()
    for i in range(10_000):            # 1000 SYNs/s for 10 s, all new sources
        ip = f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}"
        t.update(syn(i * 0.001, src_ip=ip))
    assert t.pending_count <= 3_100            # about 3 s of SYNs
    assert len(t._syns._counts) <= 5_100       # about 5 s of sources


def test_out_of_order_old_syn_outside_window_is_not_counted():
    t = SynTracker(Config(syn_burst_window=5.0, syn_pending_timeout=3.0))
    t.update(pkt(timestamp=20.0, protocol="UDP", tcp_flags=None))
    t.update(syn(10.0))  # already older than both windows relative to t=20.0
    assert t.syn_count(A) == 0
    assert t.pending_count == 0


def test_out_of_order_syn_within_window_expires_on_schedule():
    t = SynTracker(Config(syn_burst_window=5.0, syn_pending_timeout=3.0))
    t.update(syn(10.0, src_port=40001))
    t.update(syn(8.0, src_port=40002))   # out-of-order, still inside windows at t=10.0
    assert t.syn_count(A) == 2
    assert t.pending_count == 2
    t.update(pkt(timestamp=12.0, protocol="UDP", tcp_flags=None))
    assert t.pending_count == 1          # 8.0 expired (>3s), 10.0 still pending
    t.update(pkt(timestamp=14.0, protocol="UDP", tcp_flags=None))
    assert t.syn_count(A) == 1           # 8.0 expired (>5s), 10.0 still in window
    assert t.pending_count == 0