"""Notifications : console (obligatoire) et webhook de test (optionnel)."""
from __future__ import annotations


def _critical(summary: list[dict], threshold: int, include_internal: bool = False):
    return [
        s for s in summary
        if s["count"] >= threshold and (include_internal or not s.get("src_is_private"))
    ]


def notify_console(summary: list[dict], threshold: int = 5, top: int = 15) -> list[dict]:
    """Affiche les IP externes dépassant le seuil. Retourne la liste notifiée."""
    critical = _critical(summary, threshold)
    internal = [s for s in summary
                if s["count"] >= threshold and s.get("src_is_private")]
    if not critical and not internal:
        print("[INFO] Aucune IP au-dessus du seuil.")
        return []

    print(f"\n=== {len(critical)} IP(s) externe(s) suspecte(s) (seuil={threshold}) ===")
    for item in critical[:top]:
        print(
            f"  • {item['src_ip']:16} {item['period'][:16]}  "
            f"count={item['count']:3}  sev_max={item['max_severity']:2}  "
            f"score={item.get('score', '-'):>3}  {item.get('reputation', ''):10}  "
            f"hosts={','.join(item['hosts'])}"
        )
    if len(critical) > top:
        print(f"  ... et {len(critical) - top} autre(s) (voir le rapport)")
    if internal:
        print(f"\n[ATTENTION] {len(internal)} groupe(s) d'IP INTERNE(S) au-dessus du "
              f"seuil : vérifier l'actif avant toute conclusion.")
    print("\n[RAPPEL] Aucune action automatique : blocage = validation humaine.")
    return critical


def notify_webhook(summary: list[dict], webhook_url: str, threshold: int = 5) -> bool:
    """Envoie un POST JSON sur le webhook. Ne plante pas si l'envoi échoue."""
    critical = _critical(summary, threshold)
    if not critical:
        return False
    payload = {
        "source": "tp-wazuh-automatisation",
        "threshold": threshold,
        "count_ips": len(critical),
        "ips": [
            {
                "ip": i["src_ip"], "period": i["period"], "count": i["count"],
                "max_severity": i["max_severity"], "score": i.get("score"),
                "reputation": i.get("reputation"), "hosts": i["hosts"],
            }
            for i in critical[:20]
        ],
    }
    try:
        import requests
        r = requests.post(webhook_url, json=payload, timeout=10)
        r.raise_for_status()
        print(f"[OK] Webhook envoyé -> {webhook_url} (status {r.status_code})")
        return True
    except Exception as exc:
        print(f"[ERREUR] Webhook non envoyé ({type(exc).__name__}) : {exc}")
        return False
