from analyzer.explainer import (
    explain_flow,
    explain_high_rate,
    explain_rst_flood,
    explain_syn_burst,
)
from analyzer.flow_manager import FlowManager
from analyzer.models import ParsedPacket


def _make_flow(flags="S", reply_flags=None):
    fm = FlowManager()
    fm.update(
        ParsedPacket(
            timestamp=1.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol="TCP",
            size=60,
            src_port=40000,
            dst_port=80,
            tcp_flags=flags,
            service="HTTP",
        )
    )
    if reply_flags is not None:
        fm.update(
            ParsedPacket(
                timestamp=1.5,
                src_ip="10.0.0.2",
                dst_ip="10.0.0.1",
                protocol="TCP",
                size=40,
                src_port=80,
                dst_port=40000,
                tcp_flags=reply_flags,
                service="HTTP",
            )
        )
    return fm.active_flows[0]


def test_explain_syn_burst_mentions_counts_ports_and_state():
    flow = _make_flow()
    text = explain_syn_burst("10.0.0.1", syn_count=35, threshold=30, window=5.0, flows=[flow])
    assert "10.0.0.1" in text
    assert "35" in text
    assert "30" in text
    assert "SYN_SENT" in text
    assert "80" in text


def test_explain_rst_flood_mentions_reset_flows():
    flow = _make_flow(reply_flags="RA")
    text = explain_rst_flood("10.0.0.1", rst_count=20, threshold=15, window=10.0, flows=[flow])
    assert "10.0.0.1" in text
    assert "20" in text
    assert "15" in text
    assert "10.0.0.2" in text
    assert "80" in text


def test_explain_high_rate_mentions_breached_limits():
    flow = _make_flow(reply_flags="SA")
    text = explain_high_rate(
        "10.0.0.1",
        packets_per_sec=4200.0,
        bytes_per_sec=6_500_000.0,
        max_packets_per_sec=3000.0,
        max_bytes_per_sec=5_000_000.0,
        window=5.0,
        flows=[flow],
    )
    assert "4200.0 pkt/s" in text
    assert "6.50 MB/s" in text
    assert "HTTP" in text


def test_explain_flow_formats_tcp_and_udp():
    flow = _make_flow(reply_flags="SA")
    summary = explain_flow(flow)
    assert "TCP/HTTP" in summary
    assert "10.0.0.1:40000 -> 10.0.0.2:80" in summary
    assert "state=ESTABLISHED" in summary
    assert "100 B" in summary
