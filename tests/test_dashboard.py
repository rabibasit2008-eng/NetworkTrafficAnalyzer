from analyzer.config import Config
from analyzer.detectors import DetectorEngine
from analyzer.models import ParsedPacket
from dashboard.app import create_app
from dashboard.publish import publish_site
from database.db import Database


def test_dashboard_views_and_apis(tmp_path):
    cfg = Config(syn_burst_threshold=3, max_packets_per_sec=10_000)
    engine = DetectorEngine(cfg)
    for i in range(4):
        engine.process_packet(
            ParsedPacket(
                timestamp=100.0 + i * 0.1,
                src_ip="10.0.1.66",
                dst_ip="10.0.2.10",
                protocol="TCP",
                size=60,
                src_port=40000 + i,
                dst_port=80 + i,
                tcp_flags="S",
                service="HTTP" if i == 0 else None,
            )
        )
    engine.close_all_episodes()

    with Database(":memory:") as db:
        s1 = db.start_session("pcap", "sample.pcap", start_time=1000.0)
        db.update_session(s1["id"], last_seen_time=1001.0, packets_processed=4, status="STOPPED")
        alert_ids = db.upsert_alerts(engine.consume_dirty_alerts())
        db.upsert_flows(engine.flow_manager.active_flows)

        app = create_app(db)
        client = app.test_client()

        resp = client.get("/")
        assert resp.status_code == 200
        assert b"10.0.1.66" in resp.data

        resp = client.get("/flows?protocol=TCP")
        assert resp.status_code == 200
        assert b"SYN_SENT" in resp.data

        resp = client.get("/alerts?rule_id=D1")
        assert resp.status_code == 200
        assert b"SYN burst" in resp.data

        resp = client.get(f"/alerts/{alert_ids[0]}")
        assert resp.status_code == 200
        assert b"Packet Evidence" in resp.data
        assert b"10.0.2.10:80" in resp.data

        assert client.get("/alerts/9999").status_code == 404
        assert client.get("/api/stats").get_json()["total_alerts"] == 1
        assert len(client.get("/api/flows").get_json()) == 4
        assert len(client.get(f"/api/alerts/{alert_ids[0]}").get_json()["evidence_packets"]) == 4

        snapshot = publish_site(db, tmp_path)
        text = snapshot.read_text(encoding="utf-8")
        assert text.startswith("window.NTA_DATA = ")
        assert "10.0.1.66" in text
        assert "evidence_packets" in text
