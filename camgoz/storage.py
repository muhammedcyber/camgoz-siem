"""
Veri katmanı: SQLite veritabanı.

İki ana tablo var:
  events : Normalize edilmiş log olayları (Linux, Windows, demo... hepsi aynı formatta)
  alerts : Kural motoru ve UEBA'nın ürettiği alarmlar
"""

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,          -- ISO-8601 zaman damgası
    host        TEXT NOT NULL,          -- olayın gerçekleştiği makine
    source      TEXT NOT NULL,          -- linux_auth | windows_security | demo
    event_type  TEXT NOT NULL,          -- auth_success, auth_failure, sudo ...
    user        TEXT,
    src_ip      TEXT,
    event_code  TEXT,                   -- Windows Event ID ya da sshd eylemi
    message     TEXT,
    dst_port    TEXT,                   -- engellenen hedef port (firewall_block olayları için)
    raw         TEXT,
    fingerprint TEXT UNIQUE             -- aynı log iki kez gelirse ikincisi atlanır
);
CREATE INDEX IF NOT EXISTS ix_events_ts    ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_type  ON events(event_type);
CREATE INDEX IF NOT EXISTS ix_events_ip    ON events(src_ip);
CREATE INDEX IF NOT EXISTS ix_events_user  ON events(user);

CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at   TEXT NOT NULL,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    rule_id      TEXT NOT NULL,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,         -- critical | high | medium | low
    tactic       TEXT,                  -- MITRE ATT&CK taktiği
    technique_id TEXT,                  -- ör. T1110.001
    technique    TEXT,
    user         TEXT,
    src_ip       TEXT,
    host         TEXT,
    description  TEXT,
    evidence     TEXT,                  -- JSON: ilgili event id listesi
    score        REAL,                  -- UEBA anomali skoru (0-1)
    status       TEXT NOT NULL DEFAULT 'new',
    ai_analysis  TEXT,                  -- JSON: yapay zeka analizi (önbellek)
    dedup_key    TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_alerts_sev ON alerts(severity);
CREATE INDEX IF NOT EXISTS ix_alerts_st  ON alerts(status);
"""

EVENT_COLUMNS = ("ts", "host", "source", "event_type", "user",
                 "src_ip", "event_code", "message", "dst_port", "raw", "fingerprint")

# Gerçek veri ile demo verisi ayrı dosyalarda durur, birbirine asla karışmaz.
MODES = ("live", "demo")
_mode = "live"
write_lock = threading.Lock()


def current_mode() -> str:
    return _mode


def set_mode(mode: str) -> None:
    global _mode
    if mode not in MODES:
        raise ValueError("Geçersiz mod")
    _mode = mode


def db_path(mode: str | None = None):
    return config.DATA_DIR / f"{mode or _mode}.db"


def fingerprint(e: dict) -> str:
    """Olayın parmak izi: ham satır varsa ondan, yoksa alanlarından üretilir."""
    parts = [e.get("host"), e.get("source"), e.get("raw") or e.get("message"),
             "" if e.get("raw") else e.get("ts"), e.get("user"), e.get("repeat_no", 0)]
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:32]


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().replace(microsecond=0).isoformat()


def connect(read_only: bool = False, mode: str | None = None) -> sqlite3.Connection:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    if read_only:
        # Tehdit avı sorguları için: veritabanı salt okunur açılır,
        # yapay zeka yanlış bir sorgu üretse bile veri değiştirilemez.
        conn = sqlite3.connect(f"{db_path(mode).resolve().as_uri()}?mode=ro", uri=True,
                               check_same_thread=False)
    else:
        conn = sqlite3.connect(db_path(mode), check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def session(mode: str | None = None):
    conn = connect(mode=mode)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(reset: bool = False, mode: str | None = None) -> None:
    with session(mode) as db:
        if reset:
            db.executescript("DROP TABLE IF EXISTS events; DROP TABLE IF EXISTS alerts;")
        db.executescript(SCHEMA)
        # Göç: eski veritabanlarında olmayan dst_port sütununu ekle (varsa dokunma).
        have = {r[1] for r in db.execute("PRAGMA table_info(events)")}
        if "dst_port" not in have:
            db.execute("ALTER TABLE events ADD COLUMN dst_port TEXT")


def insert_events(events: list[dict], mode: str | None = None) -> int:
    """Olayları yazar, daha önce kaydedilmemiş olanların sayısını döndürür."""
    if not events:
        return 0
    for e in events:
        e.setdefault("fingerprint", fingerprint(e))
    rows = [tuple(e.get(c) for c in EVENT_COLUMNS) for e in events]
    with session(mode) as db:
        before = db.total_changes
        db.executemany(
            f"INSERT OR IGNORE INTO events ({', '.join(EVENT_COLUMNS)}) "
            f"VALUES ({', '.join('?' * len(EVENT_COLUMNS))})",
            rows,
        )
        return db.total_changes - before


def upsert_alert(db: sqlite3.Connection, alert: dict) -> bool:
    """Alarmı ekler. Aynı dedup_key ile daha önce eklenmişse son görülme
    zamanını ve kanıtları günceller (aynı saldırı için 50 alarm üretmeyiz)."""
    existing = db.execute("SELECT id, evidence FROM alerts WHERE dedup_key = ?",
                          (alert["dedup_key"],)).fetchone()
    evidence = sorted(set(alert.get("evidence", [])))
    if existing:
        merged = sorted(set(json.loads(existing["evidence"] or "[]")) | set(evidence))
        db.execute("UPDATE alerts SET last_seen = ?, evidence = ?, description = ? WHERE id = ?",
                   (alert["last_seen"], json.dumps(merged), alert["description"], existing["id"]))
        return False
    db.execute(
        """INSERT INTO alerts (created_at, first_seen, last_seen, rule_id, title, severity,
               tactic, technique_id, technique, user, src_ip, host, description,
               evidence, score, dedup_key)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (now_iso(), alert["first_seen"], alert["last_seen"], alert["rule_id"], alert["title"],
         alert["severity"], alert.get("tactic"), alert.get("technique_id"), alert.get("technique"),
         alert.get("user"), alert.get("src_ip"), alert.get("host"), alert["description"],
         json.dumps(evidence), alert.get("score"), alert["dedup_key"]),
    )
    return True


def rows_to_dicts(rows) -> list[dict]:
    return [dict(r) for r in rows]
