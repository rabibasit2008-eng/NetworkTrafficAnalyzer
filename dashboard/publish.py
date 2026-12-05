"""Write a static snapshot the dashboard folder can serve on any web host.

    python -m dashboard.publish
    python -m dashboard.publish --db traffic.db
"""

import argparse
import json
from pathlib import Path

from database.db import Database

SITE_DIR = Path(__file__).resolve().parent


def build_snapshot(db: Database) -> dict:
    """Collect overview, alerts (with packet evidence), flows, and sessions."""
    alerts: list[dict] = []
    for summary in db.get_alerts(limit=1000):
        detail = db.get_alert(summary["id"])
        if detail is not None:
            alerts.append(detail)
    return {
        "stats": db.get_stats(),
        "sessions": db.get_sessions(limit=50),
        "alerts": alerts,
        "flows": db.get_flows(limit=1000),
    }


def publish_site(db: Database, dest: str | Path | None = None) -> Path:
    """Write ``data.js`` into the dashboard directory (or ``dest``).

    The HTML pages in this folder load that file with a plain ``<script>`` tag,
    so the directory can be uploaded to any static host. No Flask process and
    no localhost bind are required to view it.
    """
    out_dir = SITE_DIR if dest is None else Path(dest)
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(build_snapshot(db), ensure_ascii=False)
    payload = payload.replace("<", "\\u003c")
    target = out_dir / "data.js"
    target.write_text(f"window.NTA_DATA = {payload};\n", encoding="utf-8")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Write dashboard/data.js so the dashboard folder can be hosted as a static site.",
    )
    parser.add_argument("--db", default="traffic.db", help="SQLite database path (default: traffic.db)")
    parser.add_argument("--dest", default=None, help="Output directory (default: the dashboard folder)")
    args = parser.parse_args(argv)
    with Database(args.db) as db:
        target = publish_site(db, Path(args.dest) if args.dest else None)
    print(f"Wrote {target}")
    print("Host the dashboard folder on any static web host and open index.html.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
