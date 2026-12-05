from database.db import Database
from evaluate import evaluate_pcap
from main import run_pcap
from traffic.generate_traffic import generate_scenario


def test_end_to_end_generate_analyze_and_evaluate(tmp_path):
    pcap_path = tmp_path / "demo.pcap"
    log_path = tmp_path / "demo_log.json"
    db_path = tmp_path / "traffic.db"

    meta = generate_scenario("syn_burst", pcap_path, log_path)
    assert meta["packet_count"] > 45

    with Database(db_path) as db:
        engine = run_pcap(str(pcap_path), db)
        assert len(engine.alerts) == 1
        alerts = db.get_alerts()
        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "D1"
        assert alerts[0]["status"] == "CLOSED"

        detail = db.get_alert(alerts[0]["id"])
        assert len(detail["evidence_packets"]) == 20

        sessions = db.get_sessions()
        assert len(sessions) == 1
        assert sessions[0]["status"] == "STOPPED"
        assert sessions[0]["packets_processed"] == meta["packet_count"]

    report = evaluate_pcap(pcap_path, log_path)
    assert report["total_attacks"] == 1
    assert report["detected_attacks"] == 1
    assert report["detection_rate"] == 1.0
    assert report["false_positives"] == 0
    assert report["naive_baseline_detected"] == 0
