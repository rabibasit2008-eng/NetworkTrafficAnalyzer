"""Detection rules (D1, D2, D3) with episode tracking and packet evidence."""

from dataclasses import dataclass, field
import time
import uuid

from analyzer.config import DEFAULT_CONFIG, Config
from analyzer.explainer import (
    explain_high_rate,
    explain_rst_flood,
    explain_syn_burst,
)
from analyzer.flow_manager import Flow, FlowManager
from analyzer.models import Alert, ParsedPacket, packet_evidence_dict
from analyzer.parser import parse_packet
from analyzer.rates import RateTracker
from analyzer.syn_tracker import SynTracker


@dataclass
class _Episode:
    alert_index: int
    episode_key: str
    rule_id: str
    alert_type: str
    src_ip: str
    start_time: float
    end_time: float
    write_time: float
    limit_value: float
    observed_value: float
    last_activity: float
    total_packets: int = 0
    ports_seen: set[int] = field(default_factory=set)
    hosts_seen: set[str] = field(default_factory=set)
    evidence_packets: list[dict] = field(default_factory=list)
    peak_pps: float = 0.0
    peak_bps: float = 0.0
    status: str = "OPEN"

    def record_packets(
        self,
        packets: list[ParsedPacket],
        evidence_limit: int,
        *,
        reverse_target: bool = False,
    ) -> None:
        for pkt in packets:
            self.total_packets += 1
            target_host = pkt.src_ip if reverse_target else pkt.dst_ip
            target_port = pkt.src_port if reverse_target else pkt.dst_port
            self.hosts_seen.add(target_host)
            if target_port is not None:
                self.ports_seen.add(target_port)
            if len(self.evidence_packets) < evidence_limit:
                self.evidence_packets.append(packet_evidence_dict(pkt))


class DetectorEngine:
    """Runs D1 (SYN burst), D2 (RST replies), and D3 (rate spike) on packets."""

    def __init__(self, config: Config = DEFAULT_CONFIG):
        self.config = config
        self.flow_manager = FlowManager(config)
        self.syn_tracker = SynTracker(config)
        self.rate_tracker = RateTracker(config)
        self.alerts: list[Alert] = []
        self._open_episodes: dict[tuple[str, str], _Episode] = {}
        self._dirty_indices: set[int] = set()
        self._expired_flows: list[Flow] = []
        self._episode_seq: int = 0
        self._instance_tag: str = uuid.uuid4().hex[:8]
        self._latest: float = float("-inf")

    def process_raw_packet(self, raw_pkt) -> list[Alert]:
        """Parse a raw Scapy packet and evaluate detection rules if valid."""
        parsed = parse_packet(raw_pkt)
        if parsed is None:
            return []
        return self.process_packet(parsed)

    def process_packet(self, pkt: ParsedPacket) -> list[Alert]:
        """Update all trackers with `pkt`, update episodes, and return new alerts."""
        self._latest = max(self._latest, pkt.timestamp)
        self.flow_manager.update(pkt)
        expired = self.flow_manager.expire_idle(self._latest)
        if expired:
            self._expired_flows.extend(expired)
        self.syn_tracker.update(pkt)
        self.rate_tracker.update(pkt)

        active_flows = self.flow_manager.active_flows
        self._close_quiet_episodes(active_flows)

        new_alerts: list[Alert] = []

        if pkt.protocol == "TCP" and pkt.is_syn and not pkt.is_rst:
            alert = self._process_d1(pkt, active_flows)
            if alert is not None:
                new_alerts.append(alert)

        if pkt.protocol == "TCP" and pkt.is_rst:
            alert = self._process_d2(pkt, active_flows)
            if alert is not None:
                new_alerts.append(alert)

        rate_alert = self._process_d3(pkt, active_flows)
        if rate_alert is not None:
            new_alerts.append(rate_alert)

        return new_alerts

    def close_all_episodes(self) -> list[Alert]:
        """Close every open episode (e.g. at end of PCAP or shutdown)."""
        closed: list[Alert] = []
        active_flows = self.flow_manager.active_flows
        for key in list(self._open_episodes):
            ep = self._open_episodes.pop(key)
            ep.status = "CLOSED"
            alert = self._build_alert(ep, active_flows)
            self.alerts[ep.alert_index] = alert
            self._dirty_indices.add(ep.alert_index)
            closed.append(alert)
        return closed

    def consume_dirty_alerts(self) -> list[Alert]:
        """Return and clear alerts created, updated, or closed since last call."""
        indices = sorted(self._dirty_indices)
        self._dirty_indices.clear()
        return [self.alerts[i] for i in indices]

    def consume_expired_flows(self) -> list[Flow]:
        """Return and clear flows expired since the previous call."""
        expired = self._expired_flows
        self._expired_flows = []
        return expired

    def _close_quiet_episodes(self, active_flows: list[Flow]) -> None:
        quiet = self.config.alert_quiet_timeout
        for key in list(self._open_episodes):
            ep = self._open_episodes[key]
            if self._latest - ep.last_activity > quiet:
                del self._open_episodes[key]
                ep.status = "CLOSED"
                self.alerts[ep.alert_index] = self._build_alert(ep, active_flows)
                self._dirty_indices.add(ep.alert_index)

    def _next_episode_key(self, rule_id: str, src_ip: str, ts: float) -> str:
        self._episode_seq += 1
        return f"{self._instance_tag}:{rule_id}:{src_ip}:{ts:.6f}:{self._episode_seq}"

    def _register_new_episode(
        self,
        ep: _Episode,
        active_flows: list[Flow],
    ) -> Alert:
        alert = self._build_alert(ep, active_flows)
        ep.alert_index = len(self.alerts)
        self.alerts.append(alert)
        self._open_episodes[(ep.rule_id, ep.src_ip)] = ep
        self._dirty_indices.add(ep.alert_index)
        return alert

    def _update_episode(self, ep: _Episode, active_flows: list[Flow]) -> None:
        self.alerts[ep.alert_index] = self._build_alert(ep, active_flows)
        self._dirty_indices.add(ep.alert_index)

    def _build_alert(self, ep: _Episode, active_flows: list[Flow]) -> Alert:
        cfg = self.config
        dst_ip = next(iter(ep.hosts_seen)) if len(ep.hosts_seen) == 1 else None
        distinct_ports = len(ep.ports_seen)
        distinct_hosts = len(ep.hosts_seen)

        if ep.rule_id == "D1":
            count = int(ep.observed_value)
            severity = "CRITICAL" if count >= cfg.syn_burst_threshold * 2 else "HIGH"
            explanation = explain_syn_burst(
                src_ip=ep.src_ip,
                syn_count=count,
                threshold=cfg.syn_burst_threshold,
                window=cfg.syn_burst_window,
                flows=active_flows,
                distinct_ports=distinct_ports,
                distinct_hosts=distinct_hosts,
            )
            summary = (
                f"SYN burst from {ep.src_ip} "
                f"({count} SYNs in {cfg.syn_burst_window:g}s, "
                f"{ep.total_packets} total)"
            )
            evidence = {
                "syn_count": count,
                "threshold": cfg.syn_burst_threshold,
                "window_seconds": cfg.syn_burst_window,
                "total_packets": ep.total_packets,
                "distinct_ports": distinct_ports,
                "distinct_hosts": distinct_hosts,
            }
        elif ep.rule_id == "D2":
            count = int(ep.observed_value)
            severity = "HIGH" if count >= cfg.rst_threshold * 2 else "MEDIUM"
            explanation = explain_rst_flood(
                src_ip=ep.src_ip,
                rst_count=count,
                threshold=cfg.rst_threshold,
                window=cfg.rst_window,
                flows=active_flows,
                distinct_ports=distinct_ports,
                distinct_hosts=distinct_hosts,
            )
            summary = (
                f"High RST rejections for {ep.src_ip} "
                f"({count} RSTs in {cfg.rst_window:g}s, "
                f"{ep.total_packets} total)"
            )
            evidence = {
                "rst_count": count,
                "threshold": cfg.rst_threshold,
                "window_seconds": cfg.rst_window,
                "total_packets": ep.total_packets,
                "distinct_ports": distinct_ports,
                "distinct_hosts": distinct_hosts,
            }
        else:
            severity = (
                "CRITICAL"
                if ep.peak_pps >= cfg.max_packets_per_sec * 2
                or ep.peak_bps >= cfg.max_bytes_per_sec * 2
                else "HIGH"
            )
            explanation = explain_high_rate(
                src_ip=ep.src_ip,
                packets_per_sec=ep.peak_pps,
                bytes_per_sec=ep.peak_bps,
                max_packets_per_sec=cfg.max_packets_per_sec,
                max_bytes_per_sec=cfg.max_bytes_per_sec,
                window=cfg.rate_window,
                flows=active_flows,
            )
            summary = (
                f"Traffic spike from {ep.src_ip} "
                f"({ep.peak_pps:.1f} pkt/s, {ep.peak_bps / 1_000_000:.2f} MB/s)"
            )
            evidence = {
                "packets_per_sec": round(ep.peak_pps, 2),
                "bytes_per_sec": round(ep.peak_bps, 2),
                "max_packets_per_sec": cfg.max_packets_per_sec,
                "max_bytes_per_sec": cfg.max_bytes_per_sec,
                "window_seconds": cfg.rate_window,
                "total_packets": ep.total_packets,
                "distinct_ports": distinct_ports,
                "distinct_hosts": distinct_hosts,
            }

        return Alert(
            rule_id=ep.rule_id,
            alert_type=ep.alert_type,
            severity=severity,
            src_ip=ep.src_ip,
            dst_ip=dst_ip,
            timestamp=ep.start_time,
            end_time=ep.end_time,
            write_time=ep.write_time,
            limit_value=ep.limit_value,
            observed_value=ep.observed_value,
            total_packets=ep.total_packets,
            distinct_ports=distinct_ports,
            distinct_hosts=distinct_hosts,
            status=ep.status,
            episode_key=ep.episode_key,
            summary=summary,
            explanation=explanation,
            evidence=evidence,
            evidence_packets=tuple(ep.evidence_packets),
        )

    def _process_d1(
        self, pkt: ParsedPacket, active_flows: list[Flow]
    ) -> Alert | None:
        cfg = self.config
        count = self.syn_tracker.syn_count(pkt.src_ip)
        ep = self._open_episodes.get(("D1", pkt.src_ip))

        if ep is not None:
            ep.end_time = max(ep.end_time, pkt.timestamp)
            ep.last_activity = max(ep.last_activity, pkt.timestamp)
            ep.observed_value = max(ep.observed_value, float(count))
            ep.record_packets([pkt], cfg.evidence_packet_limit)
            self._update_episode(ep, active_flows)
            return None

        if count < cfg.syn_burst_threshold:
            return None

        ep = _Episode(
            alert_index=-1,
            episode_key=self._next_episode_key("D1", pkt.src_ip, pkt.timestamp),
            rule_id="D1",
            alert_type="SYN_BURST",
            src_ip=pkt.src_ip,
            start_time=pkt.timestamp,
            end_time=pkt.timestamp,
            write_time=time.time(),
            limit_value=float(cfg.syn_burst_threshold),
            observed_value=float(count),
            last_activity=pkt.timestamp,
        )
        ep.record_packets(
            self.syn_tracker.syn_packets(pkt.src_ip),
            cfg.evidence_packet_limit,
        )
        return self._register_new_episode(ep, active_flows)

    def _process_d2(
        self, pkt: ParsedPacket, active_flows: list[Flow]
    ) -> Alert | None:
        cfg = self.config
        syn_sender = pkt.dst_ip
        rst_pkts = self.syn_tracker.rst_packets(syn_sender)
        # Only proceed if this RST actually matched a pending SYN.
        if not rst_pkts or rst_pkts[-1] is not pkt:
            return None

        count = self.syn_tracker.rst_count(syn_sender)
        ep = self._open_episodes.get(("D2", syn_sender))

        if ep is not None:
            ep.end_time = max(ep.end_time, pkt.timestamp)
            ep.last_activity = max(ep.last_activity, pkt.timestamp)
            ep.observed_value = max(ep.observed_value, float(count))
            ep.record_packets([pkt], cfg.evidence_packet_limit, reverse_target=True)
            self._update_episode(ep, active_flows)
            return None

        if count < cfg.rst_threshold:
            return None

        ep = _Episode(
            alert_index=-1,
            episode_key=self._next_episode_key("D2", syn_sender, pkt.timestamp),
            rule_id="D2",
            alert_type="RST_FLOOD",
            src_ip=syn_sender,
            start_time=pkt.timestamp,
            end_time=pkt.timestamp,
            write_time=time.time(),
            limit_value=float(cfg.rst_threshold),
            observed_value=float(count),
            last_activity=pkt.timestamp,
        )
        ep.record_packets(
            rst_pkts,
            cfg.evidence_packet_limit,
            reverse_target=True,
        )
        return self._register_new_episode(ep, active_flows)

    def _process_d3(
        self, pkt: ParsedPacket, active_flows: list[Flow]
    ) -> Alert | None:
        cfg = self.config
        pps = self.rate_tracker.packets_per_sec(pkt.src_ip)
        bps = self.rate_tracker.bytes_per_sec(pkt.src_ip)
        over_pps = pps > cfg.max_packets_per_sec
        over_bps = bps > cfg.max_bytes_per_sec

        ep = self._open_episodes.get(("D3", pkt.src_ip))
        if ep is not None:
            if not (over_pps or over_bps):
                return None
            ep.end_time = max(ep.end_time, pkt.timestamp)
            ep.last_activity = max(ep.last_activity, pkt.timestamp)
            ep.peak_pps = max(ep.peak_pps, pps)
            ep.peak_bps = max(ep.peak_bps, bps)
            if over_bps and (not over_pps or bps / cfg.max_bytes_per_sec >= pps / cfg.max_packets_per_sec):
                ep.limit_value = float(cfg.max_bytes_per_sec)
                ep.observed_value = ep.peak_bps
            else:
                ep.limit_value = float(cfg.max_packets_per_sec)
                ep.observed_value = ep.peak_pps
            ep.record_packets([pkt], cfg.evidence_packet_limit)
            self._update_episode(ep, active_flows)
            return None

        if not (over_pps or over_bps):
            return None

        if over_bps and (not over_pps or bps / cfg.max_bytes_per_sec >= pps / cfg.max_packets_per_sec):
            limit_val = float(cfg.max_bytes_per_sec)
            observed_val = bps
        else:
            limit_val = float(cfg.max_packets_per_sec)
            observed_val = pps

        ep = _Episode(
            alert_index=-1,
            episode_key=self._next_episode_key("D3", pkt.src_ip, pkt.timestamp),
            rule_id="D3",
            alert_type="HIGH_TRAFFIC_RATE",
            src_ip=pkt.src_ip,
            start_time=pkt.timestamp,
            end_time=pkt.timestamp,
            write_time=time.time(),
            limit_value=limit_val,
            observed_value=observed_val,
            last_activity=pkt.timestamp,
            peak_pps=pps,
            peak_bps=bps,
        )
        ep.record_packets(
            self.rate_tracker.window_packets(pkt.src_ip),
            cfg.evidence_packet_limit,
        )
        return self._register_new_episode(ep, active_flows)
