"""
Kullanıcı girişi: güvenli şifre saklama, oturum yönetimi ve roller.

Tasarım kararları (ve nedenleri):
  - Şifreler ASLA düz saklanmaz. scrypt ile hash'lenir (tek yönlü, bilerek yavaş).
  - Her kullanıcının kendine özel bir 'salt'ı vardır: aynı şifreyi kullanan iki
    kişinin hash'i bile farklı çıksın, hazır tablolarla kırılamasın diye.
  - Giriş yapınca rastgele bir oturum anahtarı üretilir; tarayıcıya HttpOnly
    çerez olarak verilir, veritabanında saklanır ve 8 saat sonra geçersizdir.
  - İki rol: 'admin' (her şeyi yapar) ve 'analyst' (inceler, kapatır, rapor alır).

Kullanıcı verisi ayrı bir dosyada (auth.db) tutulur; 'reset' komutu log
veritabanını sıfırlar ama kullanıcılara dokunmaz.
"""

import hashlib
import hmac
import secrets
import sqlite3
import time
from datetime import datetime

from . import config

DB = config.DATA_DIR / "auth.db"
SESSION_HOURS = 8
ROLES = ("admin", "analyst", "viewer")
MIN_PASSWORD = 8


def _now() -> str:
    return datetime.now().astimezone().replace(microsecond=0).isoformat()


def _conn() -> sqlite3.Connection:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB)
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        username   TEXT PRIMARY KEY,
        name       TEXT,
        role       TEXT NOT NULL,
        salt       BLOB NOT NULL,
        hash       BLOB NOT NULL,
        created_at TEXT NOT NULL)""")
    c.execute("""CREATE TABLE IF NOT EXISTS sessions (
        token    TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        expires  REAL NOT NULL)""")
    return c


def _hash(password: str, salt: bytes) -> bytes:
    """scrypt: bilerek yavaş ve bellek-yoğun. Saldırgan saniyede milyonlarca deneme yapamaz."""
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32,
                          maxmem=64 * 1024 * 1024)


def user_count() -> int:
    with _conn() as c:
        return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def create_user(username: str, password: str, name: str = "", role: str = "analyst") -> None:
    username = (username or "").strip().lower()
    if not username.isidentifier() and not username.replace(".", "").replace("-", "").isalnum():
        raise ValueError("Kullanıcı adı yalnızca harf, rakam, nokta ve tire içerebilir")
    if not username:
        raise ValueError("Kullanıcı adı boş olamaz")
    if len(password or "") < MIN_PASSWORD:
        raise ValueError(f"Şifre en az {MIN_PASSWORD} karakter olmalı")
    if role not in ROLES:
        raise ValueError("Geçersiz rol")
    salt = secrets.token_bytes(16)
    with _conn() as c:
        if c.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise ValueError("Bu kullanıcı adı zaten var")
        c.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",
                  (username, name or username, role, salt, _hash(password, salt), _now()))


def verify(username: str, password: str) -> dict | None:
    """Kullanıcı adı + şifre doğruysa kullanıcıyı döner, değilse None."""
    username = (username or "").strip().lower()
    with _conn() as c:
        row = c.execute("SELECT role, salt, hash, name FROM users WHERE username = ?", (username,)).fetchone()
    if not row:
        _hash(password or "x", b"0" * 16)  # kullanıcı yoksa da aynı süre harcansın (zaman sızdırmamak için)
        return None
    role, salt, stored, name = row
    # compare_digest: sabit süreli karşılaştırma, zamanlama saldırısına karşı
    if hmac.compare_digest(_hash(password, salt), stored):
        return {"username": username, "role": role, "name": name}
    return None


def login(username: str, password: str) -> tuple[str, dict] | None:
    user = verify(username, password)
    if not user:
        return None
    token = secrets.token_urlsafe(32)
    with _conn() as c:
        c.execute("INSERT INTO sessions VALUES (?, ?, ?)",
                  (token, user["username"], time.time() + SESSION_HOURS * 3600))
    return token, user


def session_user(token: str | None) -> dict | None:
    if not token:
        return None
    with _conn() as c:
        c.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))  # süresi geçmişleri temizle
        row = c.execute(
            "SELECT u.username, u.role, u.name FROM sessions s JOIN users u ON u.username = s.username "
            "WHERE s.token = ?", (token,)).fetchone()
    return {"username": row[0], "role": row[1], "name": row[2]} if row else None


def logout(token: str | None) -> None:
    if token:
        with _conn() as c:
            c.execute("DELETE FROM sessions WHERE token = ?", (token,))


def list_users() -> list[dict]:
    with _conn() as c:
        return [{"username": u, "name": n, "role": r, "created_at": ca}
                for u, n, r, ca in c.execute(
                    "SELECT username, name, role, created_at FROM users ORDER BY created_at")]


def count_admins() -> int:
    with _conn() as c:
        return c.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]


def set_role(username: str, role: str) -> None:
    username = (username or "").strip().lower()
    if role not in ROLES:
        raise ValueError("Geçersiz rol")
    with _conn() as c:
        row = c.execute("SELECT role FROM users WHERE username = ?", (username,)).fetchone()
        if not row:
            raise ValueError("Kullanıcı bulunamadı")
        if row[0] == "admin" and role != "admin" and \
                c.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0] <= 1:
            raise ValueError("Son yöneticinin rolü düşürülemez; önce başka birini yönetici yap")
        c.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))


def delete_user(username: str) -> None:
    username = (username or "").strip().lower()
    with _conn() as c:
        c.execute("DELETE FROM sessions WHERE username = ?", (username,))
        c.execute("DELETE FROM users WHERE username = ?", (username,))
