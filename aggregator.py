"""Agrégation des événements par IP source et par fenêtre temporelle."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

# Familles de règles utiles pour caractériser le comportement d'une IP
SSH_FAIL_RULES = {"5710", "5712"}
SSH_BRUTE_RULE = "5712"
WEB_ATTACK_RULES = {"31101", "31103", "31104", "31105", "31106"}
FIREWALL_RULE = "4100"


def _summarize(ip: str, items: list[dict]) -> dict:
    """Calcule les indicateurs d'un groupe d'événements d'une même IP."""
    rules = {i["rule_id"] for i in items if i.get("rule_id")}
    stamps = sorted(i["dt"] for i in items if i.get("dt"))
    mitre = {t for i in items for t in (i.get("mitre") or [])}
    return {
        "src_ip": ip,
        "src_is_private": items[0].get("src_is_private", False),
        "count": len(items),
        "max_severity": max((i.get("severity") or 0) for i in items),
        "hosts": sorted({i["host"] for i in items if i.get("host")}),
        "rules": sorted(rules),
        "users": sorted({str(i["src_user"]) for i in items if i.get("src_user")}),
        "mitre_techniques": sorted(mitre),
        "ssh_failures": sum(1 for i in items if i.get("rule_id") in SSH_FAIL_RULES),
        "ssh_bruteforce_alerts": sum(1 for i in items if i.get("rule_id") == SSH_BRUTE_RULE),
        "web_attacks": sum(1 for i in items if i.get("rule_id") in WEB_ATTACK_RULES),
        "firewall_events": sum(1 for i in items if i.get("rule_id") == FIREWALL_RULE),
        "first_seen": stamps[0].isoformat() if stamps else None,
        "last_seen": stamps[-1].isoformat() if stamps else None,
    }


def group_by_ip_and_period(events: list[dict], window_minutes: int = 60) -> list[dict]:
    """Regroupe par (IP source, fenêtre de `window_minutes` minutes).

    Les fenêtres sont alignées sur l'epoch UTC (60 min -> heures pleines,
    1440 min -> jours UTC). Corrige la limite du code du TP, qui ne
    fonctionnait que pour des fenêtres <= 60 minutes.
    """
    if window_minutes <= 0:
        raise ValueError("window_minutes doit être > 0")
    window_s = window_minutes * 60

    groups = defaultdict(list)
    for ev in events:
        ip, dt = ev.get("src_ip"), ev.get("dt")
        if not ip or dt is None:
            continue
        start_epoch = (int(dt.timestamp()) // window_s) * window_s
        start = datetime.fromtimestamp(start_epoch, tz=timezone.utc)
        groups[(ip, start)].append(ev)

    summary = []
    for (ip, start), items in groups.items():
        row = _summarize(ip, items)
        row["period"] = start.isoformat()
        row["period_end"] = (start + timedelta(minutes=window_minutes)).isoformat()
        summary.append(row)

    return sorted(summary, key=lambda x: (-x["count"], -x["max_severity"], x["src_ip"]))


def group_by_ip(events: list[dict]) -> list[dict]:
    """Vue globale par IP source (toutes périodes confondues)."""
    groups = defaultdict(list)
    for ev in events:
        if ev.get("src_ip"):
            groups[ev["src_ip"]].append(ev)
    summary = [_summarize(ip, items) for ip, items in groups.items()]
    return sorted(summary, key=lambda x: (-x["count"], -x["max_severity"], x["src_ip"]))
