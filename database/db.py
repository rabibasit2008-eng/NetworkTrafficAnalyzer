"""SQLite persistence for alerts, packet evidence, flows, and analyzer sessions."""

from collections.abc import Iterable
import json
from pathlib import Path
import sqlite3
import threading
import time

from analyzer.flow_manager import Flow
from analyzer.models import Alert

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mode TEXT NOT NULL,
    source TEXT NOT NULL,
    start_time REAL NOT NULL,
    last_seen_time REAL NOT NULL,
    last_packet_time REAL,
    packets_processed INTEGER NOT NULL DEFAULT 0,
    gap_seconds REAL,
    status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    episode_key TEXT UNIQUE,
    rule_id TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT,
    timestamp REAL NOT NULL,
    end_time REAL,
    write_time REAL,
    limit_value REAL NOT NULL DEFAULT 0,
    observed_value REAL NOT NULL DEFAULT 0,
    total_packets INTEGER NOT NULL DEFAULT 0,
    distinct_ports INTEGER NOT NULL DEFAULT 0,
    distinct_hosts INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'OPEN',
    summary TEXT NOT NULL,
    explanation TEXT NOT NULL,
    evidence_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
    ON alerts (timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_src
    ON alerts (rule_id, src_ip);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    timestamp REAL NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    tcp_flags TEXT,
    size INTEGER NOT NULL,
    UNIQUE (alert_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_evidence_alert
    ON evidence (alert_id, seq);

CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_key TEXT NOT NULL,
    protocol TEXT NOT NULL,
    service TEXT,
    initiator_ip TEXT NOT NULL,
    initiator_port INTEGER,
    responder_ip TEXT NOT NULL,
    responder_port INTEGER,
    start_time REAL NOT NULL,
    last_seen REAL NOT NULL,
    duration REAL NOT NULL,
    packets_forward INTEGER NOT NULL,
    packets_reverse INTEGER NOT NULL,
    packets_total INTEGER NOT NULL,
    bytes_forward INTEGER NOT NULL,
    bytes_reverse INTEGER NOT NULL,
    bytes_total INTEGER NOT NULL,
    state TEXT NOT NULL,
    flags_seen_json TEXT NOT NULL,
    UNIQUE (flow_key, start_time)
);

CREATE INDEX IF NOT EXISTS idx_flows_last_seen
    ON flows (last_seen DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_flows_ips
    ON flows (initiator_ip, responder_ip);
"""


def _serialize_flow_key(key: tuple) -> str:
    return json.dumps(list(key))


def _flow_params(flow: Flow) -> tuple:
    return (
        _serialize_flow_key(flow.key),
        flow.protocol,
        flow.service,
        flow.initiator_ip,
        flow.initiator_port,
        flow.responder_ip,
        flow.responder_port,
        flow.start_time,
        flow.last_seen,
        flow.duration,
        flow.packets_forward,
        flow.packets_reverse,
        flow.packets,
        flow.bytes_forward,
        flow.bytes_reverse,
        flow.bytes,
        flow.state,
        json.dumps(sorted(flow.flags_seen)),
    )


_UPSERT_FLOW_SQL = """
INSERT INTO flows (
    flow_key, protocol, service,
    initiator_ip, initiator_port, responder_ip, responder_port,
    start_time, last_seen, duration,
    packets_forward, packets_reverse, packets_total,
    bytes_forward, bytes_reverse, bytes_total,
    state, flags_seen_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (flow_key, start_time) DO UPDATE SET
    service = excluded.service,
    last_seen = excluded.last_seen,
    duration = excluded.duration,
    packets_forward = excluded.packets_forward,
    packets_reverse = excluded.packets_reverse,
    packets_total = excluded.packets_total,
    bytes_forward = excluded.bytes_forward,
    bytes_reverse = excluded.bytes_reverse,
    bytes_total = excluded.bytes_total,
    state = excluded.state,
    flags_seen_json = excluded.flags_seen_json
"""

_UPSERT_ALERT_SQL = """
INSERT INTO alerts (
    episode_key, rule_id, alert_type, severity, src_ip, dst_ip,
    timestamp, end_time, write_time, limit_value, observed_value,
    total_packets, distinct_ports, distinct_hosts, status,
    summary, explanation, evidence_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (episode_key) DO UPDATE SET
    severity = excluded.severity,
    dst_ip = excluded.dst_ip,
    end_time = excluded.end_time,
    observed_value = excluded.observed_value,
    total_packets = excluded.total_packets,
    distinct_ports = excluded.distinct_ports,
    distinct_hosts = excluded.distinct_hosts,
    status = excluded.status,
    summary = excluded.summary,
    explanation = excluded.explanation,
    evidence_json = excluded.evidence_json
"""

_INSERT_EVIDENCE_SQL = """
INSERT OR IGNORE INTO evidence (
    alert_id, seq, timestamp, src_ip, dst_ip, protocol,
    src_port, dst_port, tcp_flags, size
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


class Database:
    """Thread-safe SQLite wrapper for sessions, alerts, evidence, and flows."""

    def __init__(self, db_path: str | Path = "traffic.db"):
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # ---------- sessions ----------

    def start_session(
        self,
        mode: str,
        source: str,
        start_time: float | None = None,
    ) -> dict:
        """Start an analyzer run and record any gap after an unclosed prior run."""
        now = time.time() if start_time is None else start_time
        with self._lock:
            prev = self._conn.execute(
                """
                SELECT id, last_seen_time, status
                FROM sessions
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()
            gap_seconds: float | None = None
            if prev is not None and prev["status"] == "RUNNING":
                gap_seconds = max(0.0, now - float(prev["last_seen_time"]))
                self._conn.execute(
                    "UPDATE sessions SET status = 'INTERRUPTED' WHERE id = ?",
                    (prev["id"],),
                )

            cur = self._conn.execute(
                """
                INSERT INTO sessions (
                    mode, source, start_time, last_seen_time,
                    last_packet_time, packets_processed, gap_seconds, status
                ) VALUES (?, ?, ?, ?, NULL, 0, ?, 'RUNNING')
                """,
                (mode, source, now, now, gap_seconds),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM sessions WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return dict(row)

    def update_session(
        self,
        session_id: int,
        *,
        last_seen_time: float | None = None,
        last_packet_time: float | None = None,
        packets_processed: int | None = None,
        status: str | None = None,
    ) -> None:
        """Update heartbeat, packet timestamp, or completion status for a session."""
        updates: list[str] = []
        params: list = []
        if last_seen_time is not None:
            updates.append("last_seen_time = ?")
            params.append(last_seen_time)
        if last_packet_time is not None:
            updates.append("last_packet_time = ?")
            params.append(last_packet_time)
        if packets_processed is not None:
            updates.append("packets_processed = ?")
            params.append(packets_processed)
        if status is not None:
            updates.append("status = ?")
            params.append(status)
        if not updates:
            return
        params.append(session_id)
        with self._lock:
            self._conn.execute(
                f"UPDATE sessions SET {', '.join(updates)} WHERE id = ?",
                params,
            )
            self._conn.commit()

    def get_sessions(self, limit: int = 20) -> list[dict]:
        """Return analyzer sessions newest-first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM sessions ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ---------- alerts & evidence ----------

    @staticmethod
    def _alert_params(alert: Alert) -> tuple:
        write_time = time.time() if alert.write_time is None else alert.write_time
        end_time = alert.timestamp if alert.end_time is None else alert.end_time
        return (
            alert.episode_key,
            alert.rule_id,
            alert.alert_type,
            alert.severity,
            alert.src_ip,
            alert.dst_ip,
            alert.timestamp,
            end_time,
            write_time,
            alert.limit_value,
            alert.observed_value,
            alert.total_packets,
            alert.distinct_ports,
            alert.distinct_hosts,
            alert.status,
            alert.summary,
            alert.explanation,
            json.dumps(alert.evidence),
        )

    def _upsert_alert_unlocked(self, alert: Alert) -> int:
        cur = self._conn.execute(_UPSERT_ALERT_SQL, self._alert_params(alert))
        if alert.episode_key is not None:
            row = self._conn.execute(
                "SELECT id FROM alerts WHERE episode_key = ?",
                (alert.episode_key,),
            ).fetchone()
            alert_id = int(row["id"])
        else:
            alert_id = int(cur.lastrowid)

        if alert.evidence_packets:
            ev_rows = [
                (
                    alert_id,
                    seq,
                    pkt["timestamp"],
                    pkt["src_ip"],
                    pkt["dst_ip"],
                    pkt["protocol"],
                    pkt.get("src_port"),
                    pkt.get("dst_port"),
                    pkt.get("tcp_flags"),
                    pkt["size"],
                )
                for seq, pkt in enumerate(alert.evidence_packets)
            ]
            self._conn.executemany(_INSERT_EVIDENCE_SQL, ev_rows)
        return alert_id

    def upsert_alert(self, alert: Alert) -> int:
        """Insert or update an Alert episode and its packet evidence."""
        with self._lock:
            alert_id = self._upsert_alert_unlocked(alert)
            self._conn.commit()
            return alert_id

    def upsert_alerts(self, alerts: Iterable[Alert]) -> list[int]:
        """Insert or update multiple Alert episodes in one transaction."""
        alert_list = list(alerts)
        if not alert_list:
            return []
        ids: list[int] = []
        with self._lock:
            for alert in alert_list:
                ids.append(self._upsert_alert_unlocked(alert))
            self._conn.commit()
        return ids

    def insert_alert(self, alert: Alert) -> int:
        """Persist one Alert and return its row id."""
        return self.upsert_alert(alert)

    def insert_alerts(self, alerts: Iterable[Alert]) -> list[int]:
        """Persist multiple Alerts in a single transaction."""
        return self.upsert_alerts(alerts)

    def get_alerts(
        self,
        *,
        limit: int = 100,
        rule_id: str | None = None,
        src_ip: str | None = None,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[dict]:
        """Query stored alerts newest-first with optional filters."""
        clauses: list[str] = []
        params: list = []
        if rule_id is not None:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if src_ip is not None:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, episode_key, rule_id, alert_type, severity, src_ip, dst_ip,
                   timestamp, end_time, write_time, limit_value, observed_value,
                   total_packets, distinct_ports, distinct_hosts, status,
                   summary, explanation, evidence_json
            FROM alerts
            {where}
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
        """
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()

        results: list[dict] = []
        for row in rows:
            item = dict(row)
            item["evidence"] = json.loads(item.pop("evidence_json"))
            results.append(item)
        return results

    def get_alert(self, alert_id: int) -> dict | None:
        """Return a single alert by id along with its ordered evidence packets."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT id, episode_key, rule_id, alert_type, severity, src_ip, dst_ip,
                       timestamp, end_time, write_time, limit_value, observed_value,
                       total_packets, distinct_ports, distinct_hosts, status,
                       summary, explanation, evidence_json
                FROM alerts
                WHERE id = ?
                """,
                (alert_id,),
            ).fetchone()
            if row is None:
                return None
            ev_rows = self._conn.execute(
                """
                SELECT seq, timestamp, src_ip, dst_ip, protocol,
                       src_port, dst_port, tcp_flags, size
                FROM evidence
                WHERE alert_id = ?
                ORDER BY seq ASC
                """,
                (alert_id,),
            ).fetchall()

        item = dict(row)
        item["evidence"] = json.loads(item.pop("evidence_json"))
        item["evidence_packets"] = [dict(r) for r in ev_rows]
        return item

    # ---------- flows ----------

    def upsert_flow(self, flow: Flow) -> None:
        """Insert or update one Flow row."""
        with self._lock:
            self._conn.execute(_UPSERT_FLOW_SQL, _flow_params(flow))
            self._conn.commit()

    def upsert_flows(self, flows: Iterable[Flow]) -> None:
        """Insert or update multiple Flow rows in a single transaction."""
        params_list = [_flow_params(f) for f in flows]
        if not params_list:
            return
        with self._lock:
            self._conn.executemany(_UPSERT_FLOW_SQL, params_list)
            self._conn.commit()

    def get_flows(
        self,
        *,
        limit: int = 100,
        protocol: str | None = None,
        ip: str | None = None,
        state: str | None = None,
    ) -> list[dict]:
        """Query stored flows most-recently-seen-first with optional filters."""
        clauses: list[str] = []
        params: list = []
        if protocol is not None:
            clauses.append("protocol = ?")
            params.append(protocol)
        if ip is not None:
            clauses.append("(initiator_ip = ? OR responder_ip = ?)")
            params.extend([ip, ip])
        if state is not None:
            clauses.append("state = ?")
            params.append(state)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, flow_key, protocol, service,
                   initiator_ip, initiator_port, responder_ip, responder_port,
                   start_time, last_seen, duration,
                   packets_forward, packets_reverse, packets_total,
                   bytes_forward, bytes_reverse, bytes_total,
                   state, flags_seen_json
            FROM flows
            {where}
            ORDER BY last_seen DESC, id DESC
            LIMIT ?
        """
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()

        results: list[dict] = []
        for row in rows:
            item = dict(row)
            item["flow_key"] = json.loads(item["flow_key"])
            item["flags_seen"] = json.loads(item.pop("flags_seen_json"))
            results.append(item)
        return results

    def get_stats(self) -> dict:
        """Return summary counts and top talkers for the dashboard."""
        with self._lock:
            total_alerts = self._conn.execute(
                "SELECT COUNT(*) FROM alerts"
            ).fetchone()[0]
            open_alerts = self._conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'"
            ).fetchone()[0]
            rule_rows = self._conn.execute(
                "SELECT rule_id, COUNT(*) AS cnt FROM alerts GROUP BY rule_id"
            ).fetchall()
            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
            ).fetchall()
            flow_agg = self._conn.execute(
                """
                SELECT COUNT(*) AS total_flows,
                       COALESCE(SUM(packets_total), 0) AS total_packets,
                       COALESCE(SUM(bytes_total), 0) AS total_bytes
                FROM flows
                """
            ).fetchone()
            top_rows = self._conn.execute(
                """
                SELECT initiator_ip AS ip,
                       SUM(packets_total) AS packets,
                       SUM(bytes_total) AS bytes
                FROM flows
                GROUP BY initiator_ip
                ORDER BY bytes DESC
                LIMIT 5
                """
            ).fetchall()

        return {
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "alerts_by_rule": {r["rule_id"]: r["cnt"] for r in rule_rows},
            "alerts_by_severity": {r["severity"]: r["cnt"] for r in sev_rows},
            "total_flows": flow_agg["total_flows"],
            "total_packets": flow_agg["total_packets"],
            "total_bytes": flow_agg["total_bytes"],
            "top_sources": [dict(r) for r in top_rows],
        }

    def clear(self) -> None:
        """Delete all stored sessions, alerts, evidence, and flows."""
        with self._lock:
            self._conn.execute("DELETE FROM evidence")
            self._conn.execute("DELETE FROM alerts")
            self._conn.execute("DELETE FROM flows")
            self._conn.execute("DELETE FROM sessions")
            self._conn.commit()
