from scapy.layers.inet import IP, TCP

from analyzer.config import Config
from analyzer.detectors import DetectorEngine
from analyzer.models import ParsedPacket

A, B = "10.0.0.1", "10.0.0.2"


def tcp_pkt(ts, src=A, dst=B, sport=40000, dport=80, flags="S", size=60):
    return ParsedPacket(
        timestamp=ts,
        src_ip=src,
        dst_ip=dst,
        protocol="TCP",
        size=size,
        src_port=sport,
        dst_port=dport,
        tcp_flags=flags,
    )


def test_d1_syn_burst_triggers_once_per_window():
    cfg = Config(
        syn_burst_threshold=5,
        syn_burst_window=5.0,
        alert_quiet_timeout=30.0,
        max_packets_per_sec=10_000,
    )
    engine = DetectorEngine(cfg)

    alerts = []
    for i in range(25):
        alerts.extend(engine.process_packet(tcp_pkt(i * 0.1, dport=1000 + i)))

    assert len(alerts) == 1
    assert len(engine.alerts) == 1
    episode = engine.alerts[0]
    assert episode.rule_id == "D1"
    assert episode.alert_type == "SYN_BURST"
    assert episode.src_ip == A
    assert episode.dst_ip == B
    assert episode.status == "OPEN"
    assert episode.total_packets == 25
    assert episode.distinct_ports == 25
    assert episode.distinct_hosts == 1
    assert len(episode.evidence_packets) == 20  # capped at 20 counted packets
    assert "10.0.0.1" in episode.explanation

    # Burst continues before 30s quiet timeout -> updates same episode, no new alert.
    mid = []
    for i in range(5):
        mid.extend(engine.process_packet(tcp_pkt(6.0 + i * 0.1, dport=2000 + i)))
    assert mid == []
    assert engine.alerts[0].total_packets == 30

    # After > 30s of quiet, previous episode closes and a new burst opens a new episode.
    later = []
    for i in range(5):
        later.extend(engine.process_packet(tcp_pkt(40.0 + i * 0.1, dport=3000 + i)))
    assert len(later) == 1
    assert len(engine.alerts) == 2
    assert engine.alerts[0].status == "CLOSED"
    assert engine.alerts[1].status == "OPEN"


def test_d2_rst_flood_triggers_for_syn_sender():
    cfg = Config(
        syn_burst_threshold=100,
        rst_threshold=4,
        rst_window=10.0,
        max_packets_per_sec=10_000,
    )
    engine = DetectorEngine(cfg)

    alerts = []
    for i in range(4):
        ts = i * 0.2
        alerts.extend(engine.process_packet(tcp_pkt(ts, dport=2000 + i, flags="S")))
        alerts.extend(
            engine.process_packet(
                tcp_pkt(ts + 0.05, src=B, dst=A, sport=2000 + i, dport=40000, flags="RA")
            )
        )

    d2 = [a for a in alerts if a.rule_id == "D2"]
    assert len(d2) == 1
    assert d2[0].src_ip == A
    assert d2[0].dst_ip == B
    assert d2[0].evidence["rst_count"] == 4
    assert "RST" in d2[0].explanation


def test_d3_high_traffic_rate_triggers_on_bytes_or_packets():
    cfg = Config(rate_window=2.0, max_packets_per_sec=1000, max_bytes_per_sec=5000)
    engine = DetectorEngine(cfg)

    alerts = []
    # 11 packets * 1000 B over 2s window = 5500 B/s > 5000 B/s
    for i in range(11):
        alerts.extend(
            engine.process_packet(
                ParsedPacket(
                    timestamp=i * 0.05,
                    src_ip=A,
                    dst_ip=B,
                    protocol="UDP",
                    size=1000,
                    src_port=50000,
                    dst_port=53,
                    service="DNS",
                )
            )
        )

    d3 = [a for a in alerts if a.rule_id == "D3"]
    assert len(d3) == 1
    assert d3[0].src_ip == A
    assert d3[0].evidence["bytes_per_sec"] > 5000
    assert "MB/s" in d3[0].explanation


def test_process_raw_packet_handles_scapy_and_junk():
    engine = DetectorEngine(Config(syn_burst_threshold=2, max_packets_per_sec=10_000))
    assert engine.process_raw_packet("not a packet") == []
    assert engine.process_raw_packet(IP(src=A, dst=B) / TCP(sport=1, dport=80, flags="S")) == []
    alerts = engine.process_raw_packet(IP(src=A, dst=B) / TCP(sport=2, dport=80, flags="S"))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "D1"
