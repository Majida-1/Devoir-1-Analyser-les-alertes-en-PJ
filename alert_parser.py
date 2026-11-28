"""Chargement et extraction des champs clés des alertes Wazuh.

Gère :
  - fichier JSON (array) ou NDJSON (une alerte par ligne) ;
  - lignes JSON invalides (ignorées, avec compteur) ;
  - timestamps Wazuh au format "+0000" (non compris par fromisoformat < 3.11) ;
  - champs manquants (toujours via .get()) ;
  - détection des faux positifs et des IP privées.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

_TZ_SANS_DEUX_POINTS = re.compile(r"([+-]\d{2})(\d{2})$")


def load_alerts(filepath: str) -> list[dict]:
    """Lit un fichier JSON (array) ou NDJSON et retourne une liste d'alertes."""
    path = Path(filepath)
    if not path.is_file():
        raise FileNotFoundError(f"Fichier introuvable : {filepath}")

    content = path.read_text(encoding="utf-8")

    # 1) Tentative JSON classique (array ou objet unique)
    try:
        data = json.loads(content)
        alerts = data if isinstance(data, list) else [data]
        return [a for a in alerts if isinstance(a, dict)]
    except json.JSONDecodeError:
        pass

    # 2) NDJSON : une alerte par ligne, on ignore les lignes cassées
    alerts, invalid = [], 0
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                alerts.append(obj)
        except json.JSONDecodeError:
            invalid += 1
    if invalid:
        log.warning("%d ligne(s) JSON invalide(s) ignorée(s)", invalid)
    return alerts


def deduplicate(alerts: list[dict]) -> tuple[list[dict], int]:
    """Supprime les doublons selon l'id d'alerte Wazuh (idempotence)."""
    seen, unique = set(), []
    for a in alerts:
        aid = a.get("id")
        if aid is not None:
            if aid in seen:
                continue
            seen.add(aid)
        unique.append(a)
    return unique, len(alerts) - len(unique)


def parse_timestamp(value) -> Optional[datetime]:
    """Convertit un timestamp Wazuh en datetime UTC (None si invalide).

    Formats gérés : 2026-11-21T00:04:41.016+0000, ...Z, ...+00:00
    """
    if not value or not isinstance(value, str):
        return None
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    v = _TZ_SANS_DEUX_POINTS.sub(r"\1:\2", v)
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _valid_ip(value) -> Optional[str]:
    """Retourne l'IP si valide (IPv4/IPv6), sinon None ('-', '::1', texte...)."""
    if not value or not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified:
        return None
    return str(ip)


# Réseaux internes (RFC 1918). On n'utilise PAS ip.is_private : il classe aussi
# les plages de documentation (198.51.100.0/24, 203.0.113.0/24) comme privées,
# alors qu'elles servent ici d'IP d'attaquants.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def is_private_ip(ip: Optional[str]) -> bool:
    """True si l'IP appartient à un réseau interne RFC 1918."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS if net.version == addr.version)


def is_false_positive(alert: dict) -> bool:
    """Alerte marquée faux positif (groupe, commentaire ou description)."""
    rule = _as_dict(alert.get("rule"))
    groups = rule.get("groups") or []
    comment = str(alert.get("comment") or "").upper()
    description = str(rule.get("description") or "").lower()
    return (
        "false_positive" in groups
        or "FAUX POSITIF" in comment
        or "false positive" in description
    )


def extract_fields(alert: dict) -> dict:
    """Extrait les champs clés d'une alerte (tolérant aux champs absents)."""
    rule = _as_dict(alert.get("rule"))
    agent = _as_dict(alert.get("agent"))
    data = _as_dict(alert.get("data"))
    win_event = _as_dict(_as_dict(data.get("win")).get("eventdata"))
    mitre = _as_dict(rule.get("mitre"))

    src_ip = (
        _valid_ip(data.get("srcip"))
        or _valid_ip(data.get("src_ip"))
        or _valid_ip(win_event.get("ipAddress"))  # logons Windows
    )
    src_user = (
        data.get("srcuser")
        or data.get("src_user")
        or win_event.get("targetUserName")
    )

    return {
        "event_id": alert.get("id"),
        "timestamp": alert.get("timestamp"),
        "dt": parse_timestamp(alert.get("timestamp")),
        "rule_id": str(rule["id"]) if rule.get("id") is not None else None,
        "severity": rule.get("level") if isinstance(rule.get("level"), int) else 0,
        "description": rule.get("description"),
        "host": agent.get("name"),
        "agent_ip": agent.get("ip"),
        "src_ip": src_ip,
        "src_user": src_user,
        "action": data.get("action"),
        "mitre": mitre.get("technique") or [],
        "comment": alert.get("comment"),
        "false_positive": is_false_positive(alert),
        "src_is_private": is_private_ip(src_ip),
    }
