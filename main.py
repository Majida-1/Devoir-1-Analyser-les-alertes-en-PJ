#!/usr/bin/env python3
"""TP Wazuh - Automatisation & enrichissement des alertes.

Pipeline : chargement -> parsing -> agrégation IP/période -> enrichissement
-> rapports CSV/JSON -> notification -> (décision humaine).
"""
from __future__ import annotations

import argparse
import logging
import sys
from collections import Counter

from aggregator import group_by_ip, group_by_ip_and_period
from alert_parser import deduplicate, extract_fields, load_alerts
from enricher import enrich_abuseipdb, enrich_mock
from notifier import notify_console, notify_webhook
from reporter import export_report


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="TP Wazuh - agrégation et enrichissement d'alertes")
    ap.add_argument("-i", "--input", default="DEVOIR__wazuh_alerts_1000.json",
                    help="Fichier alertes (JSON array ou NDJSON)")
    ap.add_argument("-w", "--window", type=int, default=360,
                    help="Fenêtre en minutes (défaut 360 = 6 h)")
    ap.add_argument("-t", "--threshold", type=int, default=5, help="Seuil de notification")
    ap.add_argument("--webhook", default=None, help="URL du webhook de test (webhook.site)")
    ap.add_argument("--include-fp", action="store_true",
                    help="Inclure les faux positifs dans l'agrégation")
    ap.add_argument("--abuseipdb", action="store_true",
                    help="Enrichir avec AbuseIPDB (clé ABUSEIPDB_KEY dans .env)")
    ap.add_argument("--out-dir", default="reports", help="Dossier des rapports")
    ap.add_argument("-v", "--verbose", action="store_true")
    return ap


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(levelname)s: %(message)s")

    # 1) Chargement
    try:
        raw = load_alerts(args.input)
    except FileNotFoundError as exc:
        print(f"[ERREUR] {exc}")
        return 1
    print(f"[+] {len(raw)} alertes chargées")
    raw, dups = deduplicate(raw)
    if dups:
        print(f"[+] {dups} doublon(s) supprimé(s)")

    # 2) Parsing
    parsed = [extract_fields(a) for a in raw]
    bad_ts = sum(1 for p in parsed if p["dt"] is None)
    fp = [p for p in parsed if p["false_positive"]]
    statut_fp = "inclus" if args.include_fp else "exclus de l'agrégation"
    print(f"[+] {len(fp)} faux positif(s) détecté(s) ({statut_fp})")
    if bad_ts:
        print(f"[!] {bad_ts} alerte(s) avec timestamp invalide (ignorées)")

    candidates = parsed if args.include_fp else [p for p in parsed if not p["false_positive"]]
    with_ip = [p for p in candidates if p.get("src_ip")]
    print(f"[+] {len(with_ip)} alertes exploitables avec src_ip")

    # 3) Agrégation
    groups = group_by_ip_and_period(with_ip, window_minutes=args.window)
    ips = group_by_ip(with_ip)
    print(f"[+] {len(groups)} groupes IP/période, {len(ips)} IP distinctes")

    # 4) Enrichissement
    enrich_mock(groups)
    enrich_mock(ips)
    if args.abuseipdb:
        enrich_abuseipdb(ips)
        print("[+] Enrichissement AbuseIPDB terminé (voir champ 'external')")

    # 5) Rapports
    stats = {
        "input_file": args.input,
        "alerts_loaded": len(raw),
        "duplicates_removed": dups,
        "false_positives": len(fp),
        "alerts_with_src_ip": len(with_ip),
        "groups": len(groups),
        "distinct_ips": len(ips),
        "window_minutes": args.window,
        "threshold": args.threshold,
        "severity_distribution": dict(sorted(Counter(p["severity"] for p in parsed).items())),
        "top_rules": Counter(f"{p['rule_id']} - {p['description']}" for p in parsed).most_common(5),
    }
    paths = export_report(groups, ips, stats, out_dir=args.out_dir)
    print(f"[+] Rapport JSON : {paths['json']}")
    print(f"[+] Rapport CSV  : {paths['csv']}")
    print(f"[+] Rapport CSV (par IP) : {paths['ip_csv']}")

    # 6) Notification
    notify_console(groups, threshold=args.threshold)
    if args.webhook:
        notify_webhook(groups, args.webhook, threshold=args.threshold)
    return 0


if __name__ == "__main__":
    sys.exit(main())
