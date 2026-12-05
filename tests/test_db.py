import pytest

from analyzer.config import Config
from analyzer.detectors import DetectorEngine
from analyzer.flow_manager import FlowManager
from analyzer.models import Alert, ParsedPacket
from database.db import Database


def _alert(**overrides):
    fields = dict(
        rule_id="D1",
        alert_type="SYN_BURST",
        severity="HIGH",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        timestamp=10.0,
        summary="SYN burst",
        explanation="Too many SYNs.",
        evidence={"syn_count": 30, "threshold": 30},
    )
    fields.update(overrides)
    return Alert(**fields)


def test_insert_and_query_alerts(tmp_path):
    db_file = tmp_path / "test.db"
    with Database(db_file) as db:
        id1 = db.insert_alert(_alert(rule_id="D1", timestamp=10.0))
        id2 = db.insert_alert(
            _alert(
                rule_id="D2",
                alert_type="RST_FLOOD",
                severity="MEDIUM",
                src_ip="10.0.0.9",
                timestamp=20.0,
            )
        )
        assert id1 < id2

        all_alerts = db.get_alerts()
        assert [a["rule_id"] for a in all_alerts] == ["D2", "D1"]
        assert all_alerts[0]["evidence"] == {"syn_count": 30, "threshold": 30}

        assert len(db.get_alerts(rule_id="D1")) == 1
        assert len(db.get_alerts(src_ip="10.0.0.9")) == 1
        assert len(db.get_alerts(severity="HIGH")) == 1


def test_upsert_flow_updates_same_connection_and_keeps_restarted_separate():
    fm = FlowManager()
    p1 = ParsedPacket(
        timestamp=1.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol="TCP",
        size=60,
        src_port=40000,
        dst_port=80,
        tcp_flags="S",
        service="HTTP",
    )
    p2 = ParsedPacket(
        timestamp=1.5,
        src_ip="10.0.0.2",
        dst_ip="10.0.0.1",
        protocol="TCP",
        size=40,
        src_port=80,
        dst_port=40000,
        tcp_flags="SA",
        service="HTTP",
    )
    p3 = ParsedPacket(
        timestamp=2.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        protocol="TCP",
        size=40,
        src_port=40000,
        dst_port=80,
        tcp_flags="FA",
        service="HTTP",
    )

    with Database(":memory:") as db:
        flow = fm.update(p1)
        db.upsert_flow(flow)
        assert db.get_flows()[0]["packets_total"] == 1

        flow = fm.update(p2)
        db.upsert_flow(flow)
        rows = db.get_flows()
        assert len(rows) == 1
        assert rows[0]["packets_total"] == 2
        assert rows[0]["bytes_total"] == 100
        assert rows[0]["state"] == "ESTABLISHED"
        assert rows[0]["flags_seen"] == ["A", "S"]

        # Close and restart on same 4-tuple -> distinct start_time -> 2 rows
        db.upsert_flow(fm.update(p3))
        new_flow = fm.update(
            ParsedPacket(
                timestamp=5.0,
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                protocol="TCP",
                size=60,
                src_port=40000,
                dst_port=80,
                tcp_flags="S",
                service="HTTP",
            )
        )
        db.upsert_flow(new_flow)
        rows = db.get_flows()
        assert len(rows) == 2
        assert rows[0]["start_time"] == 5.0
        assert rows[1]["state"] == "CLOSED"


def test_stats_filters_and_clear():
    cfg = Config(syn_burst_threshold=3, max_packets_per_sec=10_000)
    engine = DetectorEngine(cfg)
    for i in range(3):
        engine.process_packet(
            ParsedPacket(
                timestamp=i * 0.1,
                src_ip="10.0.0.5",
                dst_ip="10.0.0.8",
                protocol="TCP",
                size=60,
                src_port=40000 + i,
                dst_port=443,
                tcp_flags="S",
                service="HTTPS",
            )
        )
    engine.process_packet(
        ParsedPacket(
            timestamp=1.0,
            src_ip="10.0.0.6",
            dst_ip="10.0.0.8",
            protocol="ICMP",
            size=84,
            icmp_type=3,
            icmp_code=1,
            icmp_id=None,
        )
    )

    with Database(":memory:") as db:
        db.insert_alerts(engine.alerts)
        db.upsert_flows(engine.flow_manager.active_flows)

        stats = db.get_stats()
        assert stats["total_alerts"] == 1
        assert stats["alerts_by_rule"] == {"D1": 1}
        assert stats["total_flows"] == 4
        assert stats["total_packets"] == 4
        assert stats["total_bytes"] == 264
        assert stats["top_sources"][0]["ip"] == "10.0.0.5"

        assert len(db.get_flows(protocol="ICMP")) == 1
        assert len(db.get_flows(ip="10.0.0.8")) == 4
        assert len(db.get_flows(state="SYN_SENT")) == 3

        db.clear()
        assert db.get_alerts() == []
        assert db.get_flows() == []


def test_session_gap_recording_and_alert_evidence_roundtrip():
    cfg = Config(syn_burst_threshold=3, max_packets_per_sec=10_000)
    engine = DetectorEngine(cfg)
    for i in range(5):
        engine.process_packet(
            ParsedPacket(
                timestamp=10.0 + i * 0.1,
                src_ip="10.0.1.66",
                dst_ip="10.0.2.10",
                protocol="TCP",
                size=60,
                src_port=40000 + i,
                dst_port=1000 + i,
                tcp_flags="S",
            )
        )
    engine.close_all_episodes()

    with Database(":memory:") as db:
        s1 = db.start_session("live", "eth1", start_time=100.0)
        db.update_session(s1["id"], last_seen_time=104.0, packets_processed=5)
        # Simulate kill -9 (never marked STOPPED), then restart at t=110.0 -> 6s gap
        s2 = db.start_session("live", "eth1", start_time=110.0)
        assert s2["gap_seconds"] == pytest.approx(6.0)

        alert_ids = db.upsert_alerts(engine.consume_dirty_alerts())
        assert len(alert_ids) == 1
        detail = db.get_alert(alert_ids[0])
        assert detail is not None
        assert detail["status"] == "CLOSED"
        assert detail["total_packets"] == 5
        assert detail["distinct_ports"] == 5
        assert len(detail["evidence_packets"]) == 5
        assert detail["evidence_packets"][0]["dst_port"] == 1000
