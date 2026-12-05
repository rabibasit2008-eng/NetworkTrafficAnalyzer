import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

import analyzer.capture as capture
from analyzer.capture import analyze_pcap, iter_pcap, sniff_live
from analyzer.config import Config


def test_iter_and_analyze_pcap(tmp_path):
    pcap_file = tmp_path / "sample.pcap"
    pkts = [
        Ether() / ARP(),  # ignored non-IPv4
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40001, dport=80, flags="S"),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40002, dport=81, flags="S"),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40003, dport=82, flags="S"),
    ]
    for idx, p in enumerate(pkts):
        p.time = 100.0 + idx * 0.1
    wrpcap(str(pcap_file), pkts)

    parsed = list(iter_pcap(pcap_file))
    assert len(parsed) == 3

    seen_alerts = []
    engine = analyze_pcap(
        pcap_file,
        config=Config(syn_burst_threshold=3, max_packets_per_sec=10_000),
        on_alert=seen_alerts.append,
    )
    assert len(engine.alerts) == 1
    assert seen_alerts == engine.alerts
    assert engine.alerts[0].rule_id == "D1"


def test_iter_pcap_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        list(iter_pcap(tmp_path / "does_not_exist.pcap"))


def test_sniff_live_forwards_valid_packets(monkeypatch):
    fake_packets = [
        Ether() / ARP(),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S"),
    ]

    def fake_sniff(**kwargs):
        for p in fake_packets:
            kwargs["prn"](p)

    monkeypatch.setattr(capture, "sniff", fake_sniff)

    received = []
    count = sniff_live(received.append, iface="eth0", count=2)
    assert count == 1
    assert len(received) == 1
    assert received[0].dst_port == 80
