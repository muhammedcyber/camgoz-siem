"""Tespit hattı: olayları yükle → kuralları + UEBA'yı çalıştır → alarmları kaydet."""

from datetime import datetime

from .. import storage
from . import rules, ueba


def load_events(mode: str | None = None) -> list[dict]:
    with storage.session(mode) as db:
        events = storage.rows_to_dicts(db.execute(
            "SELECT id, ts, host, source, event_type, user, src_ip, event_code, message, dst_port "
            "FROM events ORDER BY ts, id"))
    for e in events:
        e["_dt"] = datetime.fromisoformat(e["ts"])
    return events


def run(mode: str | None = None, ml: bool = True) -> dict:
    mode = mode or storage.current_mode()
    with storage.write_lock:   # canlı toplayıcı ve arayüz aynı anda çalıştırabilir
        return _run(mode, ml)


def _run(mode: str, ml: bool) -> dict:
    events = load_events(mode)
    found = []
    per_rule = {}
    for rule in rules.RULES:
        hits = rule.detect(events)
        per_rule[rule.id] = len(hits)
        found += hits
    ml_hits = ueba.detect(events) if ml else []
    per_rule["CG-ML1"] = len(ml_hits)
    found += ml_hits

    new = 0
    with storage.session(mode) as db:
        for alert in found:
            new += storage.upsert_alert(db, alert)
    return {"events": len(events), "alerts": len(found), "new_alerts": new, "per_rule": per_rule}
