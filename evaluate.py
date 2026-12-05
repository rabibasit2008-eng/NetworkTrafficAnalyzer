"""Evaluate analyzer alerts against ground-truth traffic logs and a naive baseline."""

import argparse
from collections import deque
import json
from pathlib import Path

from analyzer.capture import analyze_pcap, iter_pcap
from analyzer.config import DEFAULT_CONFIG, Config


def run_naive_baseline(pcap_path: str | Path, config: Config = DEFAULT_CONFIG) -> list[dict]:
    """Naive global-threshold baseline (no per-source windows, no RST tracking)."""
    events: deque[tuple[float, int]] = deque()
    total_bytes = 0
    alerts: list[dict] = []
    last_alert = float("-inf")
    window = config.rate_window

    for pkt in iter_pcap(pcap_path):
        events.append((pkt.timestamp, pkt.size))
        total_bytes += pkt.size
        cutoff = pkt.timestamp - window
        while events and events[0][0] < cutoff:
            _, sz = events.popleft()
            total_bytes -= sz

        pps = len(events) / window
        bps = total_bytes / window
        if (pps > config.max_packets_per_sec or bps > config.max_bytes_per_sec) and (
            pkt.timestamp - last_alert >= config.alert_quiet_timeout
        ):
            last_alert = pkt.timestamp
            alerts.append({"timestamp": pkt.timestamp, "pps": pps, "bps": bps})
    return alerts


def evaluate_pcap(pcap_path: str | Path, log_path: str | Path, config: Config = DEFAULT_CONFIG) -> dict:
    """Compute detection rate, false-positive count, alert delay, and baseline comparison."""
    ground_truth = json.loads(Path(log_path).read_text(encoding="utf-8"))
    attacks = ground_truth.get("attacks", [])
    engine = analyze_pcap(pcap_path, config)

    detected = 0
    delays: list[float] = []
    matched_alert_keys: set[str | None] = set()

    for atk in attacks:
        rule = atk["expected_rule"]
        src = atk["src_ip"]
        start = atk["start_time"]
        end = atk["end_time"]
        matches = [
            a for a in engine.alerts
            if a.rule_id == rule
            and a.src_ip == src
            and start <= a.timestamp <= end + config.rst_window
        ]
        if matches:
            detected += 1
            first = min(matches, key=lambda a: a.timestamp)
            delays.append(first.timestamp - start)
            matched_alert_keys.add(first.episode_key)

    false_positives = [
        a for a in engine.alerts
        if a.episode_key not in matched_alert_keys
        and not any(
            atk["src_ip"] == a.src_ip
            and atk["start_time"] <= a.timestamp <= atk["end_time"] + config.rst_window
            for atk in attacks
        )
    ]

    naive_alerts = run_naive_baseline(pcap_path, config)
    naive_detected = sum(
        1
        for atk in attacks
        if any(atk["start_time"] <= na["timestamp"] <= atk["end_time"] + config.rate_window for na in naive_alerts)
    )

    total_attacks = len(attacks)
    return {
        "pcap": str(pcap_path),
        "total_attacks": total_attacks,
        "detected_attacks": detected,
        "detection_rate": (detected / total_attacks) if total_attacks else 1.0,
        "false_positives": len(false_positives),
        "avg_packet_delay_seconds": (sum(delays) / len(delays)) if delays else None,
        "total_alerts": len(engine.alerts),
        "naive_baseline_detected": naive_detected,
        "naive_baseline_detection_rate": (naive_detected / total_attacks) if total_attacks else 1.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate analyzer accuracy against a ground-truth log")
    parser.add_argument("--pcap", required=True, help="Path to capture .pcap")
    parser.add_argument("--log", required=True, help="Path to ground-truth .json log")
    args = parser.parse_args()

    report = evaluate_pcap(args.pcap, args.log)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
