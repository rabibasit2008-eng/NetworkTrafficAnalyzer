"""CLI entry point connecting packet capture, DetectorEngine, SQLite, and Flask."""

import argparse
import signal
import threading
import time

from analyzer.capture import iter_pcap, sniff_live
from analyzer.config import DEFAULT_CONFIG, Config
from analyzer.detectors import DetectorEngine
from analyzer.flow_manager import Flow, make_flow_key
from analyzer.models import ParsedPacket
from dashboard.app import create_app
from dashboard.publish import publish_site
from database.db import Database


class PipelineRunner:
    """Coordinates DetectorEngine and periodic SQLite flushing."""

    def __init__(self, db: Database, config: Config = DEFAULT_CONFIG):
        self.db = db
        self.config = config
        self.engine = DetectorEngine(config)
        self._lock = threading.Lock()
        self._dirty_flows: dict[tuple, Flow] = {}
        self._packets_processed: int = 0
        self._last_packet_time: float | None = None
        self._session_id: int | None = None

    def start_session(self, mode: str, source: str) -> dict:
        session = self.db.start_session(mode, source)
        self._session_id = session["id"]
        return session

    def process_one(self, pkt: ParsedPacket) -> None:
        with self._lock:
            new_alerts = self.engine.process_packet(pkt)
            self._packets_processed += 1
            self._last_packet_time = (
                pkt.timestamp
                if self._last_packet_time is None
                else max(self._last_packet_time, pkt.timestamp)
            )
            flow = self.engine.flow_manager.get(make_flow_key(pkt))
            if flow is not None:
                self._dirty_flows[flow.key] = flow

        if new_alerts:
            self.flush()

    def flush(self, *, status: str | None = None) -> None:
        with self._lock:
            dirty_alerts = self.engine.consume_dirty_alerts()
            expired_flows = self.engine.consume_expired_flows()
            flows_to_write = list(self._dirty_flows.values()) + expired_flows
            self._dirty_flows.clear()
            packets = self._packets_processed
            last_pkt_ts = self._last_packet_time
            session_id = self._session_id

        if dirty_alerts:
            self.db.upsert_alerts(dirty_alerts)
        if flows_to_write:
            self.db.upsert_flows(flows_to_write)
        if session_id is not None:
            self.db.update_session(
                session_id,
                last_seen_time=time.time(),
                last_packet_time=last_pkt_ts,
                packets_processed=packets,
                status=status,
            )

    def finish(self) -> None:
        with self._lock:
            self.engine.close_all_episodes()
            for flow in self.engine.flow_manager.active_flows:
                self._dirty_flows[flow.key] = flow
        self.flush(status="STOPPED")


def run_pcap(
    pcap_path: str,
    db: Database,
    config: Config = DEFAULT_CONFIG,
) -> DetectorEngine:
    """Analyze a PCAP file, persist results to SQLite, and return the engine."""
    runner = PipelineRunner(db, config)
    runner.start_session("pcap", str(pcap_path))
    last_flush = time.monotonic()

    try:
        for pkt in iter_pcap(pcap_path):
            runner.process_one(pkt)
            now = time.monotonic()
            if now - last_flush >= config.flush_interval:
                runner.flush()
                last_flush = now
    finally:
        runner.finish()

    return runner.engine


def run_live(
    iface: str,
    db: Database,
    config: Config = DEFAULT_CONFIG,
    *,
    bpf_filter: str | None = None,
    count: int = 0,
    timeout: float | None = None,
    stop_event: threading.Event | None = None,
) -> DetectorEngine:
    """Sniff live packets from `iface` and flush flows/alerts every flush_interval."""
    runner = PipelineRunner(db, config)
    runner.start_session("live", iface)
    done = stop_event or threading.Event()

    def _flush_loop() -> None:
        while not done.wait(config.flush_interval):
            runner.flush()

    flusher = threading.Thread(target=_flush_loop, daemon=True)
    flusher.start()

    try:
        sniff_live(
            runner.process_one,
            iface=iface,
            count=count,
            timeout=timeout,
            bpf_filter=bpf_filter,
            stop_filter=(lambda _: done.is_set()),
        )
    finally:
        done.set()
        flusher.join(timeout=config.flush_interval + 1.0)
        runner.finish()

    return runner.engine


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer with Explainable Alerts",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pcap", help="Analyze packets from a .pcap/.pcapng file")
    mode.add_argument("--live", metavar="IFACE", help="Capture live packets from interface (e.g. eth1)")
    mode.add_argument("--serve-only", action="store_true", help="Serve the Flask dashboard from --db")
    mode.add_argument(
        "--publish",
        action="store_true",
        help="Write the hostable static dashboard (dashboard/data.js) from --db",
    )

    parser.add_argument("--db", default="traffic.db", help="SQLite database path (default: traffic.db)")
    parser.add_argument("--filter", dest="bpf_filter", help="Optional BPF filter for --live")
    parser.add_argument("--count", type=int, default=0, help="Packet limit for --live (0 = unlimited)")
    parser.add_argument("--timeout", type=float, default=None, help="Capture timeout in seconds for --live")
    parser.add_argument("--serve", action="store_true", help="Run the Flask dashboard alongside or after capture")
    parser.add_argument("--host", default="127.0.0.1", help="Dashboard bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Dashboard port (default: 5000)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = DEFAULT_CONFIG

    with Database(args.db) as db:
        if args.publish:
            target = publish_site(db)
            print(f"Hostable dashboard snapshot written to {target}")
            return 0

        if args.pcap:
            engine = run_pcap(args.pcap, db, config)
            snapshot = publish_site(db)
            print(
                f"Analyzed {args.pcap}: {len(engine.alerts)} alert(s), "
                f"{db.get_stats()['total_flows']} flow(s) stored in {args.db}."
            )
            print(f"Static dashboard updated: {snapshot}")
            if args.serve:
                app = create_app(db)
                app.run(host=args.host, port=args.port, use_reloader=False)
            return 0

        if args.serve_only:
            print(f"Static dashboard updated: {publish_site(db)}")
            app = create_app(db)
            app.run(host=args.host, port=args.port, use_reloader=False)
            return 0

        stop_event = threading.Event()

        def _handle_sig(signum, frame):
            stop_event.set()

        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)

        if args.serve:
            capture_thread = threading.Thread(
                target=run_live,
                args=(args.live, db, config),
                kwargs={
                    "bpf_filter": args.bpf_filter,
                    "count": args.count,
                    "timeout": args.timeout,
                    "stop_event": stop_event,
                },
                daemon=True,
            )
            capture_thread.start()
            try:
                app = create_app(db)
                app.run(host=args.host, port=args.port, use_reloader=False)
            finally:
                stop_event.set()
                capture_thread.join(timeout=5.0)
                print(f"Static dashboard updated: {publish_site(db)}")
        else:
            run_live(
                args.live,
                db,
                config,
                bpf_filter=args.bpf_filter,
                count=args.count,
                timeout=args.timeout,
                stop_event=stop_event,
            )
            print(f"Static dashboard updated: {publish_site(db)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
