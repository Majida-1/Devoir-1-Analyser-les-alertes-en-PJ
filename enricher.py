"""Enrichissement des résumés d'IP : scoring mock + AbuseIPDB (optionnel).

Principe : l'enrichissement ne DÉCIDE rien, il aide l'analyste à prioriser.
Si une source externe est indisponible, le pipeline continue (dégradation
gracieuse) et le champ `external` contient l'erreur.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

try:  # python-dotenv est optionnel
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def _score(item: dict) -> int:
    """Score de risque 0-100 basé sur le volume, la sévérité et les indices."""
    score = 0
    count = item["count"]
    score += 45 if count >= 20 else 30 if count >= 10 else 15 if count >= 5 else 0
    score += 20 if item["max_severity"] >= 10 else 10 if item["max_severity"] >= 7 else 0
    score += 15 if item.get("ssh_bruteforce_alerts") else 0
    score += 10 if item.get("web_attacks") else 0
    score += 10 if len(item.get("hosts", [])) >= 3 else 0  # cible plusieurs hôtes
    return min(score, 100)


def _tags(item: dict) -> list[str]:
    tags = []
    if item.get("ssh_bruteforce_alerts"):
        tags.append("ssh_bruteforce")
    elif item.get("ssh_failures"):
        tags.append("ssh_failed_logins")
    if item.get("web_attacks"):
        tags.append("web_attack")
    if item.get("firewall_events"):
        tags.append("firewall_activity")
    if len(item.get("hosts", [])) >= 3:
        tags.append("multi_host_target")
    if item.get("src_is_private"):
        tags.append("internal_source")
    return tags


def enrich_mock(summary: list[dict]) -> list[dict]:
    """Ajoute reputation, score, tags et action recommandée (mock, hors-ligne)."""
    for item in summary:
        score = _score(item)
        if item.get("src_is_private"):
            # IP interne : le contexte (actif connu, scanner interne) décide.
            item["reputation"] = "internal_to_review"
            item["score"] = min(score, 40)
            item["recommendation"] = (
                "IP interne : vérifier l'actif / whitelist (scan de vulnérabilités ?)"
            )
        elif score >= 70:
            item["reputation"] = "high_risk"
            item["score"] = score
            item["recommendation"] = "Validation humaine requise avant tout blocage"
        elif score >= 40:
            item["reputation"] = "suspicious"
            item["score"] = score
            item["recommendation"] = "Surveiller et corréler avec d'autres sources"
        else:
            item["reputation"] = "low"
            item["score"] = score
            item["recommendation"] = "Aucune action, garder pour historique"
        item["tags"] = _tags(item)
        item["enriched"] = True
    return summary


# --------------------------------------------------------------------------
# AbuseIPDB (optionnel)
# --------------------------------------------------------------------------
def _load_cache(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def check_abuseipdb(ip: str) -> dict:
    """Interroge AbuseIPDB (clé dans .env : ABUSEIPDB_KEY). Ne lève jamais."""
    key = os.getenv("ABUSEIPDB_KEY")
    if not key:
        return {"error": "no_key"}
    try:
        import requests
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
            timeout=8,
        )
    except Exception as exc:  # réseau, DNS, module requests absent...
        return {"error": f"unavailable: {type(exc).__name__}"}
    if r.status_code != 200:
        return {"error": f"http_{r.status_code}"}
    d = r.json().get("data", {})
    return {
        "abuse_score": d.get("abuseConfidenceScore"),
        "country": d.get("countryCode"),
        "total_reports": d.get("totalReports"),
    }


def enrich_abuseipdb(summary: list[dict], max_lookups: int = 10,
                     cache_file: str = ".abuseipdb_cache.json") -> list[dict]:
    """Ajoute item['external'] pour les IP publiques (cache + limite de requêtes)."""
    cache_path = Path(cache_file)
    cache = _load_cache(cache_path)
    lookups = 0
    for item in summary:
        ip = item["src_ip"]
        if item.get("src_is_private"):
            continue
        if ip in cache and "error" not in cache[ip]:
            item["external"] = cache[ip]
            continue
        if lookups >= max_lookups:  # protège le quota du plan gratuit
            item["external"] = {"error": "lookup_limit_reached"}
            continue
        lookups += 1
        result = check_abuseipdb(ip)
        item["external"] = result
        if "error" not in result:
            cache[ip] = result
            # Le score externe peut relever la priorité, jamais l'abaisser.
            ext = result.get("abuse_score") or 0
            item["score"] = max(item.get("score", 0), ext)
    try:
        cache_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except OSError:
        pass
    return summary
