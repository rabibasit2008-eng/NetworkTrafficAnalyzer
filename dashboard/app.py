"""Flask dashboard for flows, explainable alerts, packet evidence, and sessions."""

from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, abort, jsonify, render_template, request

from database.db import Database


def _fmt_ts(ts: float | None) -> str:
    if ts is None:
        return "—"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"


def _fmt_bytes(num: int | float) -> str:
    if num >= 1_000_000:
        return f"{num / 1_000_000:.2f} MB"
    if num >= 1_000:
        return f"{num / 1_000:.1f} KB"
    return f"{int(num)} B"


def create_app(db: Database | str | Path = "traffic.db") -> Flask:
    """Create and configure the Flask dashboard application."""
    app = Flask(__name__, template_folder="templates")
    database = db if isinstance(db, Database) else Database(db)
    app.config["DB"] = database

    app.jinja_env.filters["fmt_ts"] = _fmt_ts
    app.jinja_env.filters["fmt_bytes"] = _fmt_bytes

    def get_db() -> Database:
        return app.config["DB"]

    @app.route("/")
    def index():
        store = get_db()
        stats = store.get_stats()
        alerts = store.get_alerts(limit=10)
        sessions = store.get_sessions(limit=5)
        return render_template(
            "index.html",
            stats=stats,
            alerts=alerts,
            sessions=sessions,
            active_nav="overview",
        )

    @app.route("/flows")
    def flows_view():
        store = get_db()
        protocol = request.args.get("protocol", "").strip() or None
        ip = request.args.get("ip", "").strip() or None
        state = request.args.get("state", "").strip() or None
        limit = min(max(request.args.get("limit", 200, type=int), 1), 1000)

        flows = store.get_flows(
            limit=limit,
            protocol=protocol,
            ip=ip,
            state=state,
        )
        return render_template(
            "flows.html",
            flows=flows,
            filters={"protocol": protocol or "", "ip": ip or "", "state": state or ""},
            active_nav="flows",
        )

    @app.route("/alerts")
    def alerts_view():
        store = get_db()
        rule_id = request.args.get("rule_id", "").strip() or None
        status = request.args.get("status", "").strip() or None
        src_ip = request.args.get("src_ip", "").strip() or None
        limit = min(max(request.args.get("limit", 200, type=int), 1), 1000)

        alerts = store.get_alerts(
            limit=limit,
            rule_id=rule_id,
            status=status,
            src_ip=src_ip,
        )
        return render_template(
            "alerts.html",
            alerts=alerts,
            filters={"rule_id": rule_id or "", "status": status or "", "src_ip": src_ip or ""},
            active_nav="alerts",
        )

    @app.route("/alerts/<int:alert_id>")
    def alert_detail(alert_id: int):
        store = get_db()
        alert = store.get_alert(alert_id)
        if alert is None:
            abort(404)
        return render_template(
            "alert_detail.html",
            alert=alert,
            active_nav="alerts",
        )

    @app.route("/api/stats")
    def api_stats():
        return jsonify(get_db().get_stats())

    @app.route("/api/alerts")
    def api_alerts():
        store = get_db()
        rule_id = request.args.get("rule_id") or None
        status = request.args.get("status") or None
        src_ip = request.args.get("src_ip") or None
        limit = min(max(request.args.get("limit", 100, type=int), 1), 1000)
        return jsonify(store.get_alerts(limit=limit, rule_id=rule_id, status=status, src_ip=src_ip))

    @app.route("/api/alerts/<int:alert_id>")
    def api_alert_detail(alert_id: int):
        alert = get_db().get_alert(alert_id)
        if alert is None:
            return jsonify({"error": "Alert not found"}), 404
        return jsonify(alert)

    @app.route("/api/flows")
    def api_flows():
        store = get_db()
        protocol = request.args.get("protocol") or None
        ip = request.args.get("ip") or None
        state = request.args.get("state") or None
        limit = min(max(request.args.get("limit", 100, type=int), 1), 1000)
        return jsonify(store.get_flows(limit=limit, protocol=protocol, ip=ip, state=state))

    @app.route("/api/sessions")
    def api_sessions():
        limit = min(max(request.args.get("limit", 20, type=int), 1), 200)
        return jsonify(get_db().get_sessions(limit=limit))

    return app
