"""Export des rapports CSV + JSON (horodatés, dans reports/)."""
from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

GROUP_FIELDS = [
    "src_ip", "period", "period_end", "count", "max_severity", "score",
    "reputation", "hosts", "rules", "users", "mitre_techniques", "tags",
    "ssh_failures", "web_attacks", "first_seen", "last_seen", "recommendation",
]


def _flat(value):
    return ";".join(map(str, value)) if isinstance(value, list) else value


def _write_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _flat(row.get(k, "")) for k in fields})


def export_report(groups: list[dict], ips: list[dict], stats: dict,
                  out_dir: str = "reports") -> dict:
    """Écrit alert_summary_*.json/.csv et ip_summary_*.csv. Retourne les chemins."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    json_path = out / f"alert_summary_{ts}.json"
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "stats": stats,
        "groups": groups,
        "ips": ips,
    }
    json_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    csv_path = out / f"alert_summary_{ts}.csv"
    _write_csv(csv_path, groups, GROUP_FIELDS)

    ip_csv_path = out / f"ip_summary_{ts}.csv"
    ip_fields = [f for f in GROUP_FIELDS if f not in ("period", "period_end")]
    _write_csv(ip_csv_path, ips, ip_fields)

    return {"json": str(json_path), "csv": str(csv_path), "ip_csv": str(ip_csv_path)}
