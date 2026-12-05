"""Generate reproducible lab PCAP captures and ground-truth logs for S1/S2."""

import argparse
import json
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap


def _build_normal_traffic(
    start_ts: float,
    duration: float = 20.0,
    client_ips: tuple[str, str] = ("10.0.1.11", "10.0.1.12"),
    server_ip: str = "10.0.2.10",
) -> list:
    packets = []
    t = start_ts
    port = 41000
    step = 0
    while t < start_ts + duration:
        client = client_ips[step % len(client_ips)]
        # DNS query + reply
        packets.append(
            _timed(Ether() / IP(src=client, dst=server_ip) / UDP(sport=port, dport=53) / Raw(b"\x00" * 24), t)
        )
        packets.append(
            _timed(Ether() / IP(src=server_ip, dst=client) / UDP(sport=53, dport=port) / Raw(b"\x00" * 64), t + 0.01)
        )
        # HTTP handshake + data + FIN
        dport = 80 if step % 2 == 0 else 443
        packets.append(_timed(Ether() / IP(src=client, dst=server_ip) / TCP(sport=port + 1, dport=dport, flags="S"), t + 0.02))
        packets.append(_timed(Ether() / IP(src=server_ip, dst=client) / TCP(sport=dport, dport=port + 1, flags="SA"), t + 0.03))
        packets.append(_timed(Ether() / IP(src=client, dst=server_ip) / TCP(sport=port + 1, dport=dport, flags="A"), t + 0.04))
        packets.append(
            _timed(
                Ether() / IP(src=server_ip, dst=client) / TCP(sport=dport, dport=port + 1, flags="PA") / Raw(b"x" * 800),
                t + 0.05,
            )
        )
        packets.append(_timed(Ether() / IP(src=client, dst=server_ip) / TCP(sport=port + 1, dport=dport, flags="FA"), t + 0.06))
        # ICMP ping
        packets.append(_timed(Ether() / IP(src=client, dst=server_ip) / ICMP(type=8, code=0, id=100 + step, seq=1), t + 0.1))
        packets.append(_timed(Ether() / IP(src=server_ip, dst=client) / ICMP(type=0, code=0, id=100 + step, seq=1), t + 0.11))

        port += 2
        step += 1
        t += 0.5
    return packets


def _build_syn_burst(
    start_ts: float,
    attacker_ip: str = "10.0.1.66",
    server_ip: str = "10.0.2.10",
    count: int = 45,
) -> tuple[list, dict]:
    packets = [
        _timed(
            Ether() / IP(src=attacker_ip, dst=server_ip) / TCP(sport=45000 + i, dport=80, flags="S"),
            start_ts + i * 0.05,
        )
        for i in range(count)
    ]
    end_ts = start_ts + (count - 1) * 0.05
    log = {
        "attack_type": "syn_burst",
        "expected_rule": "D1",
        "src_ip": attacker_ip,
        "start_time": start_ts,
        "end_time": end_ts,
    }
    return packets, log


def _build_port_scan(
    start_ts: float,
    attacker_ip: str = "10.0.1.66",
    server_ip: str = "10.0.2.10",
    count: int = 25,
) -> tuple[list, dict]:
    packets = []
    for i in range(count):
        ts = start_ts + i * 0.1
        dport = 1000 + i
        packets.append(_timed(Ether() / IP(src=attacker_ip, dst=server_ip) / TCP(sport=46000, dport=dport, flags="S"), ts))
        packets.append(_timed(Ether() / IP(src=server_ip, dst=attacker_ip) / TCP(sport=dport, dport=46000, flags="RA"), ts + 0.01))
    end_ts = start_ts + (count - 1) * 0.1 + 0.01
    log = {
        "attack_type": "port_scan",
        "expected_rule": "D2",
        "src_ip": attacker_ip,
        "start_time": start_ts,
        "end_time": end_ts,
    }
    return packets, log


def _build_heavy_transfer(
    start_ts: float,
    attacker_ip: str = "10.0.1.66",
    server_ip: str = "10.0.2.10",
    duration: float = 3.0,
) -> tuple[list, dict]:
    # ~10 MB/s using 1400-byte UDP datagrams (~7200 pkt/s -> 3500 pkts in 0.5s or smaller demo burst)
    # Generate 22,000 * 1400 B over 3.0s (~10.27 MB/s, ~7333 pkt/s) -> triggers D3 under default Config!
    count = 22_000
    dt = duration / count
    payload = Raw(b"A" * 1372)
    base = Ether() / IP(src=attacker_ip, dst=server_ip) / UDP(sport=50001, dport=5201) / payload
    packets = [_timed(base.copy(), start_ts + i * dt) for i in range(count)]
    log = {
        "attack_type": "heavy_transfer",
        "expected_rule": "D3",
        "src_ip": attacker_ip,
        "start_time": start_ts,
        "end_time": start_ts + duration,
    }
    return packets, log


def _timed(pkt, ts: float):
    pkt.time = ts
    return pkt


def generate_scenario(
    scenario: str,
    out_pcap: str | Path,
    out_log: str | Path | None = None,
    base_time: float = 1_700_000_000.0,
) -> dict:
    """Write a synthetic scenario PCAP and return its ground-truth metadata."""
    packets = _build_normal_traffic(base_time, duration=20.0)
    events: list[dict] = []

    if scenario in ("syn_burst", "all"):
        pkts, log = _build_syn_burst(base_time + 5.0)
        packets.extend(pkts)
        events.append(log)
    if scenario in ("port_scan", "all"):
        offset = 45.0 if scenario == "all" else 5.0
        pkts, log = _build_port_scan(base_time + offset)
        packets.extend(pkts)
        events.append(log)
    if scenario in ("heavy_transfer", "all"):
        offset = 90.0 if scenario == "all" else 5.0
        pkts, log = _build_heavy_transfer(base_time + offset)
        packets.extend(pkts)
        events.append(log)

    packets.sort(key=lambda p: float(p.time))
    pcap_path = Path(out_pcap)
    pcap_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(pcap_path), packets)

    metadata = {
        "scenario": scenario,
        "pcap": str(pcap_path),
        "packet_count": len(packets),
        "start_time": base_time,
        "end_time": float(packets[-1].time) if packets else base_time,
        "attacks": events,
    }
    if out_log is not None:
        log_path = Path(out_log)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate lab PCAP traffic and ground-truth logs")
    parser.add_argument(
        "--scenario",
        choices=["normal", "syn_burst", "port_scan", "heavy_transfer", "all"],
        default="all",
    )
    parser.add_argument("--out", default="captures/demo.pcap", help="Output PCAP path")
    parser.add_argument("--log", default="captures/demo_log.json", help="Output ground-truth JSON log path")
    args = parser.parse_args()

    meta = generate_scenario(args.scenario, args.out, args.log)
    print(f"Generated {meta['packet_count']} packets in {meta['pcap']} ({len(meta['attacks'])} attack(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
