import pytest

from analyzer.config import Config
from analyzer.flow_manager import FlowManager, make_flow_key
from analyzer.models import ParsedPacket

A, B = "10.0.0.1", "10.0.0.2"


def pkt(**overrides):
    fields = dict(
        timestamp=1.0, src_ip=A, dst_ip=B, protocol="TCP", size=60,
        src_port=40000, dst_port=80, tcp_flags="S",
    )
    fields.update(overrides)
    return ParsedPacket(**fields)


def reply(**overrides):
    """The same conversation, travelling from B back to A."""
    base = dict(src_ip=B, dst_ip=A, src_port=80, dst_port=40000, tcp_flags="SA")
    base.update(overrides)
    return pkt(**base)


# ---------- flow keys ----------

def test_both_directions_share_one_key():
    assert make_flow_key(pkt()) == make_flow_key(reply())


def test_different_ports_are_different_flows():
    assert make_flow_key(pkt(src_port=1)) != make_flow_key(pkt(src_port=2))


def test_tcp_and_udp_on_same_ports_are_different_flows():
    assert make_flow_key(pkt(protocol="TCP")) != make_flow_key(
        pkt(protocol="UDP", tcp_flags=None)
    )


def test_icmp_flows_are_separated_by_echo_id():
    def echo(i):
        return pkt(protocol="ICMP", src_port=None, dst_port=None,
                   tcp_flags=None, icmp_type=8, icmp_code=0, icmp_id=i)
    assert make_flow_key(echo(1)) != make_flow_key(echo(2))
    assert make_flow_key(echo(1)) == make_flow_key(echo(1))


def test_icmp_request_and_reply_share_a_flow():
    req = pkt(protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None,
              icmp_type=8, icmp_code=0, icmp_id=7)
    rep = pkt(protocol="ICMP", src_ip=B, dst_ip=A, src_port=None, dst_port=None,
              tcp_flags=None, icmp_type=0, icmp_code=0, icmp_id=7)
    assert make_flow_key(req) == make_flow_key(rep)


def test_other_protocol_keys_on_ip_pair_only():
    p = pkt(protocol="OTHER", src_port=None, dst_port=None, tcp_flags=None)
    assert make_flow_key(p) == make_flow_key(
        pkt(protocol="OTHER", src_ip=B, dst_ip=A, src_port=None, dst_port=None,
            tcp_flags=None)
    )


def test_loopback_flow_key_handles_missing_port_without_type_error():
    p1 = pkt(src_ip=A, dst_ip=A, src_port=None, dst_port=80)
    p2 = pkt(src_ip=A, dst_ip=A, src_port=80, dst_port=None)
    assert make_flow_key(p1) == make_flow_key(p2)


# ---------- counting ----------

def test_first_packet_creates_flow_with_initiator_and_responder():
    fm = FlowManager()
    flow = fm.update(pkt(service="HTTP"))
    assert len(fm) == 1
    assert (flow.initiator_ip, flow.initiator_port) == (A, 40000)
    assert (flow.responder_ip, flow.responder_port) == (B, 80)
    assert flow.service == "HTTP"
    assert flow.start_time == flow.last_seen == 1.0


def test_packets_and_bytes_are_counted_per_direction():
    fm = FlowManager()
    fm.update(pkt(size=60))
    fm.update(reply(timestamp=1.1, size=40))
    flow = fm.update(pkt(timestamp=1.2, tcp_flags="A", size=100))
    assert len(fm) == 1
    assert (flow.packets_forward, flow.packets_reverse) == (2, 1)
    assert (flow.bytes_forward, flow.bytes_reverse) == (160, 40)
    assert flow.packets == 3 and flow.bytes == 200
    assert flow.duration == pytest.approx(0.2)


def test_last_seen_never_moves_backwards():
    fm = FlowManager()
    fm.update(pkt(timestamp=5.0))
    flow = fm.update(pkt(timestamp=4.0, tcp_flags="A"))
    assert flow.last_seen == 5.0


# ---------- TCP state ----------

def test_handshake_reaches_established():
    fm = FlowManager()
    fm.update(pkt())
    assert fm.active_flows[0].state == "SYN_SENT"
    fm.update(reply(timestamp=1.1))
    flow = fm.update(pkt(timestamp=1.2, tcp_flags="A"))
    assert flow.syn_seen and flow.syn_ack_seen
    assert flow.state == "ESTABLISHED"


def test_rst_reply_to_syn_marks_flow_reset():
    fm = FlowManager()
    fm.update(pkt())
    flow = fm.update(reply(timestamp=1.1, tcp_flags="RA"))
    assert flow.rst_seen and flow.closed
    assert flow.state == "RESET"
    assert not flow.syn_ack_seen


def test_sra_packet_does_not_mark_syn_ack_seen():
    fm = FlowManager()
    fm.update(pkt())
    flow = fm.update(reply(timestamp=1.1, tcp_flags="SRA"))
    assert flow.rst_seen and flow.state == "RESET"
    assert not flow.syn_ack_seen


def test_fin_closes_flow():
    fm = FlowManager()
    fm.update(pkt())
    flow = fm.update(pkt(timestamp=2.0, tcp_flags="FA"))
    assert flow.state == "CLOSED"


def test_capture_starting_mid_connection_is_other():
    fm = FlowManager()
    assert fm.update(pkt(tcp_flags="PA")).state == "OTHER"


def test_non_tcp_flow_state_is_na():
    fm = FlowManager()
    flow = fm.update(pkt(protocol="UDP", tcp_flags=None))
    assert flow.state == "n/a"


def test_flags_seen_collects_letters():
    fm = FlowManager()
    fm.update(pkt(tcp_flags="S"))
    flow = fm.update(reply(tcp_flags="SA"))
    assert flow.flags_seen == {"S", "A"}


def test_syn_from_responder_side_is_not_counted_as_initiator_syn():
    # Simultaneous-open style: SYN arrives from the reverse side first seen A.
    fm = FlowManager()
    fm.update(pkt(tcp_flags="A"))
    flow = fm.update(reply(tcp_flags="S"))
    assert not flow.syn_seen


# ---------- port reuse ----------

def test_new_syn_after_close_starts_a_new_flow():
    fm = FlowManager()
    fm.update(pkt(timestamp=1.0))
    fm.update(reply(timestamp=1.1, tcp_flags="RA"))
    flow = fm.update(pkt(timestamp=2.0))
    assert len(fm) == 1
    assert flow.packets == 1 and flow.start_time == 2.0
    assert flow.state == "SYN_SENT"


def test_retransmitted_syn_on_open_flow_stays_in_same_flow():
    fm = FlowManager()
    fm.update(pkt(timestamp=1.0))
    flow = fm.update(pkt(timestamp=2.0))
    assert flow.packets_forward == 2


# ---------- expiry ----------

def test_idle_flow_is_expired_and_removed():
    fm = FlowManager(Config(flow_idle_timeout=10))
    fm.update(pkt(timestamp=0.0))
    assert fm.expire_idle(now=5.0) == []
    expired = fm.expire_idle(now=10.5)
    assert len(expired) == 1 and len(fm) == 0


def test_active_flow_survives_expiry():
    fm = FlowManager(Config(flow_idle_timeout=10))
    fm.update(pkt(timestamp=0.0, src_port=1))
    fm.update(pkt(timestamp=9.0, src_port=2))
    expired = fm.expire_idle(now=12.0)
    assert [f.initiator_port for f in expired] == [1]
    assert [f.initiator_port for f in fm.active_flows] == [2]


def test_traffic_refreshes_a_flow_so_it_does_not_expire():
    fm = FlowManager(Config(flow_idle_timeout=10))
    fm.update(pkt(timestamp=0.0))
    fm.update(reply(timestamp=8.0, tcp_flags="A"))
    assert fm.expire_idle(now=15.0) == []


# ---------- memory bound ----------

def test_max_flows_evicts_least_recently_active():
    fm = FlowManager(Config(max_flows=3))
    for port in (1, 2, 3):
        fm.update(pkt(timestamp=float(port), src_port=port))
    fm.update(pkt(timestamp=4.0, src_port=1, tcp_flags="A"))  # refresh port 1
    fm.update(pkt(timestamp=5.0, src_port=4))                 # forces one out
    ports = sorted(f.initiator_port for f in fm.active_flows)
    assert len(fm) == 3
    assert ports == [1, 3, 4]  # port 2 was the stalest


def test_spoofed_flood_cannot_grow_table_past_limit():
    fm = FlowManager(Config(max_flows=100))
    for i in range(1000):
        fm.update(pkt(timestamp=i * 0.001, src_ip=f"192.0.{i // 250}.{i % 250 + 1}"))
    assert len(fm) == 100


def test_out_of_order_packets_do_not_block_idle_expiry():
    fm = FlowManager(Config(flow_idle_timeout=10))
    fm.update(pkt(timestamp=20.0, src_port=1))
    fm.update(pkt(timestamp=5.0, src_port=2))
    fm.update(pkt(timestamp=18.0, src_port=1, tcp_flags="A"))
    expired = fm.expire_idle(now=22.0)  # cutoff = 12.0; port 2 (last_seen=5.0) must expire
    assert [f.initiator_port for f in expired] == [2]
    assert [f.initiator_port for f in fm.active_flows] == [1]