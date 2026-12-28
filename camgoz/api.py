"""
REST API (FastAPI) + web arayüzünün sunulması.

Arayüz (web/ klasörü) bu API'yi çağırarak verileri gösterir.
Otomatik API dokümantasyonu: http://127.0.0.1:8800/docs
"""

import csv
import io
import json
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__, auth, cases, config, explain, storage
from .ai import analyst, llm
from .detection import engine, rules
from .ingest import demo
from .ingest.live import collector
from .system import monitor


@asynccontextmanager
async def lifespan(_: FastAPI):
    collector.start()
    monitor.start()
    yield
    monitor.stop()
    collector.stop()


app = FastAPI(title="Camgöz SIEM API", version=__version__, lifespan=lifespan)
# Tarayıcıda açık başka bir site bu API'ye istek gönderemesin (DNS rebinding ve CSRF koruması)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", config.HOST])


@app.middleware("http")
async def same_origin_only(request: Request, call_next):
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD") and origin and origin.split("//")[-1] != request.headers.get("host"):
        return JSONResponse({"detail": "Başka bir siteden gelen istek reddedildi"}, 403)
    return await call_next(request)


@app.middleware("http")
async def no_stale_ui(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-cache"   # güncellemeden sonra eski arayüz görünmesin
    return response


# Giriş yapılmadan erişilebilen tek API uçları (gerisi oturum ister)
PUBLIC_API = {"/api/auth/status", "/api/auth/setup", "/api/auth/login", "/api/auth/logout"}


@app.middleware("http")
async def require_login(request: Request, call_next):
    """Her /api çağrısında geçerli oturum arar; yoksa 401 döner. Arayüz dosyaları serbesttir."""
    path = request.url.path
    if path.startswith("/api/") and path not in PUBLIC_API:
        user = auth.session_user(request.cookies.get("camgoz_session"))
        if not user:
            return JSONResponse({"detail": "Giriş gerekli"}, status_code=401)
        if user["role"] == "viewer" and request.method not in ("GET", "HEAD"):
            return JSONResponse({"detail": "İzleyici hesabı yalnızca görüntüler, değişiklik yapamaz"}, status_code=403)
        request.state.user = user
    return await call_next(request)


class LoginBody(BaseModel):
    username: str
    password: str


class SetupBody(BaseModel):
    username: str
    password: str
    name: str = ""


class NewUserBody(BaseModel):
    username: str
    password: str
    name: str = ""
    role: str = "analyst"


def _set_session(response: Response, token: str) -> None:
    response.set_cookie("camgoz_session", token, max_age=auth.SESSION_HOURS * 3600,
                        httponly=True, samesite="strict")


@app.get("/api/auth/status")
def auth_status(request: Request):
    """Arayüz açılışta bunu sorar: kurulum mu gerekli, giriş mi, yoksa zaten girilmiş mi?"""
    return {"needs_setup": auth.user_count() == 0,
            "user": auth.session_user(request.cookies.get("camgoz_session"))}


@app.post("/api/auth/setup")
def auth_setup(body: SetupBody, response: Response):
    """İlk yönetici hesabını oluşturur. Yalnızca hiç kullanıcı yokken çalışır (varsayılan şifre yok)."""
    if auth.user_count() > 0:
        raise HTTPException(403, "Kurulum zaten yapılmış")
    try:
        auth.create_user(body.username, body.password, body.name, role="admin")
    except ValueError as e:
        raise HTTPException(400, str(e))
    token, user = auth.login(body.username, body.password)
    _set_session(response, token)
    return {"user": user}


@app.post("/api/auth/login")
def auth_login(body: LoginBody, response: Response):
    result = auth.login(body.username, body.password)
    if not result:
        raise HTTPException(401, "Kullanıcı adı ya da şifre hatalı")
    token, user = result
    _set_session(response, token)
    return {"user": user}


@app.post("/api/auth/logout")
def auth_logout(request: Request, response: Response):
    auth.logout(request.cookies.get("camgoz_session"))
    response.delete_cookie("camgoz_session")
    return {"ok": True}


@app.get("/api/auth/users")
def auth_users(request: Request):
    if request.state.user["role"] != "admin":
        raise HTTPException(403, "Bu işlem için yönetici olmalısın")
    return {"users": auth.list_users(), "me": request.state.user}


@app.post("/api/auth/users")
def auth_add_user(body: NewUserBody, request: Request):
    if request.state.user["role"] != "admin":
        raise HTTPException(403, "Bu işlem için yönetici olmalısın")
    try:
        auth.create_user(body.username, body.password, body.name, body.role)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


class RoleBody(BaseModel):
    role: str


@app.patch("/api/auth/users/{username}")
def auth_set_role(username: str, body: RoleBody, request: Request):
    if request.state.user["role"] != "admin":
        raise HTTPException(403, "Bu işlem için yönetici olmalısın")
    try:
        auth.set_role(username, body.role)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


@app.delete("/api/auth/users/{username}")
def auth_del_user(username: str, request: Request):
    if request.state.user["role"] != "admin":
        raise HTTPException(403, "Bu işlem için yönetici olmalısın")
    if username.strip().lower() == request.state.user["username"]:
        raise HTTPException(400, "Kendi hesabını silemezsin")
    auth.delete_user(username)
    return {"ok": True}


def _anchor(db) -> datetime:
    """Zaman aralığının bitişi: canlıda şu an, demoda verinin son anı."""
    latest = db.execute("SELECT MAX(ts) FROM events").fetchone()[0]
    if latest and storage.current_mode() == "demo":
        return datetime.fromisoformat(latest)
    return datetime.now().astimezone().replace(microsecond=0)


ALERT_COLUMNS = ("id, first_seen, last_seen, rule_id, title, severity, tactic, technique_id, user, src_ip, "
                 "host, status, score, ai_analysis IS NOT NULL AS analyzed")


# --------------------------------------------------------------------------- #
# Genel durum
# --------------------------------------------------------------------------- #

@app.get("/api/status")
def status():
    with storage.session() as db:
        events, last = db.execute("SELECT COUNT(*), MAX(ts) FROM events").fetchone()
        open_alerts = db.execute("SELECT COUNT(*) FROM alerts WHERE status IN ('new','investigating')").fetchone()[0]
        hosts = [r[0] for r in db.execute("SELECT DISTINCT host FROM events ORDER BY host LIMIT 200")]
        alerts = storage.rows_to_dicts(db.execute(f"SELECT {ALERT_COLUMNS} FROM alerts"))
    open_now = [a for a in alerts if a["status"] in ("new", "investigating")]
    open_critical = sum(a["severity"] == "critical" for a in open_now)
    open_high = sum(a["severity"] == "high" for a in open_now)
    # Canlı uyarı modalı için en son görülen ciddi (kritik/yüksek) alarmın özeti
    serious = sorted((a for a in open_now if a["severity"] in ("critical", "high")),
                     key=lambda a: a["last_seen"] or "", reverse=True)
    top = serious[0] if serious else None
    top_alert = top and {"id": top["id"], "title": top["title"], "host": top["host"],
                         "severity": top["severity"], "rule_id": top["rule_id"]}
    return {"version": __version__, "mode": storage.current_mode(), "events": events, "last_event": last,
            "open_alerts": open_alerts, "critical": open_critical, "high": open_high, "top_alert": top_alert,
            "open_cases": sum(c["new"] > 0 for c in cases.build(alerts)), "hosts": hosts, "ai": llm.status()}


class ModeUpdate(BaseModel):
    mode: str


@app.post("/api/mode")
def set_mode(body: ModeUpdate):
    if body.mode not in storage.MODES:
        raise HTTPException(400, "Geçersiz mod")
    if body.mode == "demo":
        load_demo(only_if_empty=True)
    storage.set_mode(body.mode)
    return {"mode": body.mode}


def load_demo(only_if_empty: bool = False) -> dict | None:
    storage.init_db(mode="demo")
    with storage.session("demo") as db:
        filled = db.execute("SELECT EXISTS(SELECT 1 FROM events)").fetchone()[0]
    if filled and only_if_empty:
        return None
    storage.init_db(reset=True, mode="demo")
    storage.insert_events(demo.generate(), mode="demo")
    return engine.run("demo")


@app.get("/api/sources")
def sources(request: Request):
    if request.state.user["role"] != "admin":
        raise HTTPException(403, "Cihaz bağlama yalnızca yöneticilere açıktır")
    with storage.session("live") as db:
        counts = {(r[0], r[1]): {"events": r[2], "last": r[3]} for r in db.execute(
            "SELECT host, source, COUNT(*), MAX(ts) FROM events GROUP BY host, source")}
    machines = {}
    for (host, source), c in counts.items():
        machines[host] = {"host": host, "kind": "Windows" if source.startswith("windows") else "Linux",
                          "ip": None, "lines": None, **c}
    for host, seen in list(collector.hosts.items()):
        m = machines.setdefault(host, {"host": host, "kind": "Linux", "events": 0, "last": None})
        m.update(ip=seen["ip"], lines=seen["lines"], last=seen["last"])
    return {"machines": sorted(machines.values(), key=lambda m: m["last"] or "", reverse=True),
            "windows": collector.windows, "syslog": {**collector.syslog, "port": config.SYSLOG_PORT}}


@app.get("/api/overview")
def overview(hours: int = 24):
    hours = max(1, min(hours, 24 * 30))
    with storage.session() as db:
        end = _anchor(db)
        start = end - timedelta(hours=hours)
        s = start.isoformat()
        ev = storage.rows_to_dicts(db.execute(
            "SELECT id, ts, host, event_type, user, src_ip FROM events WHERE ts >= ? ORDER BY ts DESC LIMIT 20000", (s,)))
        alerts = storage.rows_to_dicts(db.execute(
            f"SELECT {ALERT_COLUMNS} FROM alerts WHERE last_seen >= ?", (s,)))
    kinds = Counter(e["event_type"] for e in ev)
    with storage.session() as db:
        prev = dict(db.execute("SELECT event_type, COUNT(*) FROM events WHERE ts >= ? AND ts < ? GROUP BY event_type",
                               ((start - timedelta(hours=hours)).isoformat(), s)).fetchall())
        first = db.execute("SELECT MIN(ts) FROM events").fetchone()[0]
        devices_total = db.execute("SELECT COUNT(DISTINCT host) FROM events").fetchone()[0]
    # Önceki dönemin tamamında veri yoksa yüzde karşılaştırması yanıltır
    comparable = bool(first) and first <= (start - timedelta(hours=hours * 0.95)).isoformat()
    # Grafikler için aralığı 48 eşit dilime böl
    n = 48
    timeline = [{"t": (start + (end - start) * i / n).isoformat(), "ok": 0, "bad": 0, "other": 0, "all": 0, "ips": set(), "alerts": 0}
                for i in range(n)]

    def slot(ts: str) -> dict:
        pos = (datetime.fromisoformat(ts) - start) / (end - start)
        return timeline[min(n - 1, max(0, int(pos * n)))]

    for e in ev:
        b = slot(e["ts"])
        b["all"] += 1
        b["ok"] += e["event_type"] == "auth_success"
        b["bad"] += e["event_type"] == "auth_failure"
        b["other"] += not e["event_type"].startswith("auth_")
        if e["src_ip"] and not config.is_internal(e["src_ip"]):
            b["ips"].add(e["src_ip"])
    for a in alerts:
        slot(a["first_seen"])["alerts"] += 1
    for b in timeline:
        b["ips"] = len(b["ips"])
    hosts: dict[str, dict] = {}
    for e in ev:
        h = hosts.setdefault(e["host"], {"host": e["host"], "events": 0, "failures": 0, "last": e["ts"], "slots": [0] * 24,
                                         "severity": dict.fromkeys(cases.SEVERITY, 0)})
        h["events"] += 1
        h["failures"] += e["event_type"] == "auth_failure"
        h["last"] = max(h["last"], e["ts"])
        pos = (datetime.fromisoformat(e["ts"]) - start) / (end - start)
        h["slots"][min(23, max(0, int(pos * 24)))] += 1
    for a in alerts:
        if a["host"] in hosts and a["status"] in ("new", "investigating"):
            hosts[a["host"]]["severity"][a["severity"]] += 1
    rule_hits = Counter((a["rule_id"], a["title"], a["severity"] if a["rule_id"] != "CG-ML1" else "high") for a in alerts)
    severity = Counter(a["severity"] for a in alerts if a["status"] in ("new", "investigating"))
    flagged = {a["src_ip"] for a in alerts if a["src_ip"]}
    fails = [e for e in ev if e["event_type"] == "auth_failure" and e["src_ip"]]
    accounts: dict[str, set] = {}
    for e in fails:
        accounts.setdefault(e["src_ip"], set()).add(e["user"])
    open_alerts = [a for a in alerts if a["status"] in ("new", "investigating")]
    return {
        "range": {"start": s, "end": end.isoformat(), "hours": hours},
        "counts": {
            "events": len(ev), "failures": kinds["auth_failure"], "successes": kinds["auth_success"],
            "external_ips": len({e["src_ip"] for e in ev if e["src_ip"] and not config.is_internal(e["src_ip"])}),
            "open_alerts": len(open_alerts), "critical": sum(a["severity"] == "critical" for a in open_alerts),
        },
        # Harita için en yeni 4000 nokta yeterli
        "events": [[e["id"], e["ts"], e["host"], e["event_type"], e["user"], e["src_ip"]] for e in ev[:4000]],
        "timeline": timeline,
        "hosts": sorted(hosts.values(), key=lambda h: h["events"], reverse=True),
        "devices_total": devices_total,
        "rules": [{"id": k[0], "title": k[1], "severity": k[2], "hits": n} for k, n in rule_hits.most_common(7)],
        "previous": {"comparable": comparable, "events": sum(prev.values()), "failures": prev.get("auth_failure", 0),
                     "successes": prev.get("auth_success", 0)},
        "severity": {k: severity[k] for k in cases.SEVERITY},
        "kinds": dict(kinds.most_common()),
        "tactics": dict(Counter(a["tactic"] for a in alerts if a["tactic"])),
        "cases": cases.build(alerts),
        "top_ips": [{"ip": ip, "failures": n, "accounts": len(accounts[ip]),
                     "external": not config.is_internal(ip), "flagged": ip in flagged}
                    for ip, n in Counter(e["src_ip"] for e in fails).most_common(8)],
    }


# --------------------------------------------------------------------------- #
# Alarmlar
# --------------------------------------------------------------------------- #

@app.get("/api/notifications")
def notifications():
    """Zil paneli için: açık (new/investigating) alarmlar, en son görülenden başlayarak."""
    with storage.session() as db:
        return storage.rows_to_dicts(db.execute(
            f"SELECT {ALERT_COLUMNS} FROM alerts WHERE status IN ('new', 'investigating') "
            "ORDER BY first_seen DESC LIMIT 12"))


@app.get("/api/alerts")
def list_alerts(severity: str | None = None, status: str | None = None, q: str | None = None):
    sql = f"SELECT {ALERT_COLUMNS} FROM alerts WHERE 1=1"
    params = []
    if severity:
        sql += " AND severity = ?"; params.append(severity)
    if status:
        sql += " AND status = ?"; params.append(status)
    if q:
        sql += " AND (title LIKE ? OR user LIKE ? OR src_ip LIKE ? OR host LIKE ? OR description LIKE ?)"
        params += [f"%{q}%"] * 5
    sql += " ORDER BY first_seen DESC"
    with storage.session() as db:
        return cases.build(storage.rows_to_dicts(db.execute(sql, params)))


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int):
    with storage.session() as db:
        row = db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Alarm bulunamadı")
    alert = dict(row)
    alert["ai_analysis"] = json.loads(alert["ai_analysis"]) if alert["ai_analysis"] else None
    alert["evidence_events"] = analyst._evidence(alert)
    alert["related"] = analyst.related_alerts(alert)
    rule = rules.RULES_BY_ID.get(alert["rule_id"])
    alert["rule_kind"] = "Kural" if rule else "Makine öğrenmesi"
    return alert


class StatusUpdate(BaseModel):
    status: str


@app.patch("/api/alerts/{alert_id}")
def update_alert(alert_id: int, body: StatusUpdate):
    if body.status not in ("new", "investigating", "resolved", "false_positive"):
        raise HTTPException(400, "Geçersiz durum")
    with storage.session() as db:
        db.execute("UPDATE alerts SET status = ? WHERE id = ?", (body.status, alert_id))
    return {"ok": True}


@app.post("/api/alerts/{alert_id}/seen")
def mark_seen(alert_id: int):
    """Vaka açıldığında o vakanın bütün 'yeni' alarmlarını 'inceleniyor' yapar; rozet görülen vakayı saymaz."""
    with storage.session() as db:
        alerts = storage.rows_to_dicts(db.execute(f"SELECT {ALERT_COLUMNS} FROM alerts"))
        ids = next(([a["id"] for a in c["alerts"] if a["status"] == "new"]
                    for c in cases.build(alerts) if any(a["id"] == alert_id for a in c["alerts"])), [])
        if ids:
            db.executemany("UPDATE alerts SET status = 'investigating' WHERE id = ?", [(i,) for i in ids])
    return {"ok": True}


@app.post("/api/alerts/{alert_id}/analyze")
def analyze_alert(alert_id: int, force: bool = False):
    with storage.session() as db:
        if not db.execute("SELECT 1 FROM alerts WHERE id = ?", (alert_id,)).fetchone():
            raise HTTPException(404, "Alarm bulunamadı")
    return analyst.explain_alert(alert_id, force=force)


# --------------------------------------------------------------------------- #
# Olaylar, tehdit avı, kurallar
# --------------------------------------------------------------------------- #

@app.get("/api/events")
def list_events(q: str | None = None, event_type: str | None = None, host: str | None = None,
                since: str | None = None, until: str | None = None, limit: int = 200, offset: int = 0):
    sql = "SELECT id, ts, host, source, event_type, user, src_ip, event_code, message, dst_port FROM events WHERE 1=1"
    params = []
    if q:
        sql += " AND (user LIKE ? OR src_ip LIKE ? OR message LIKE ?)"; params += [f"%{q}%"] * 3
    if event_type:
        sql += " AND event_type = ?"; params.append(event_type)
    if host:
        sql += " AND host = ?"; params.append(host)
    if since:
        sql += " AND julianday(ts) >= julianday(?)"; params.append(since)
    if until:
        sql += " AND julianday(ts) < julianday(?)"; params.append(until)
    with storage.session() as db:
        total = db.execute(sql.replace("SELECT id, ts, host, source, event_type, user, src_ip, event_code, message",
                                       "SELECT COUNT(*)"), params).fetchone()[0]
        rows = storage.rows_to_dicts(db.execute(sql + " ORDER BY ts DESC LIMIT ? OFFSET ?",
                                                params + [min(limit, 500), offset]))
    return {"total": total, "rows": rows}


@app.get("/api/events/{event_id}")
def get_event(event_id: int):
    info = explain.explain_event(event_id)
    if not info:
        raise HTTPException(404, "Olay bulunamadı")
    return info


@app.post("/api/events/{event_id}/comment")
def comment_event(event_id: int):
    info = get_event(event_id)
    try:
        return analyst.comment_event(info)
    except llm.LLMUnavailable:
        raise HTTPException(503, "Ollama'ya ulaşılamadı. Başlat menüsünden Ollama'yı açıp tekrar dene.")


@app.get("/api/system")
def system():
    """Camgöz'ün çalıştığı bilgisayar ve servislerin durumu (her zaman gerçek değerler)."""
    return {**monitor.snapshot(), "services": {
        "windows": collector.windows, "syslog": {**collector.syslog, "port": config.SYSLOG_PORT}, "ai": llm.status()}}


@app.get("/api/devices")
def devices():
    """Her cihaz için son 7 günün günlük log sayısı ve özet."""
    with storage.session() as db:
        end = _anchor(db)
        days = [(end - timedelta(days=i)).date().isoformat() for i in range(6, -1, -1)]
        rows = db.execute("SELECT host, source, substr(ts, 1, 10) AS d, COUNT(*) AS n, SUM(event_type = 'auth_failure') AS bad, "
                          "MAX(ts) AS last FROM events WHERE d >= ? GROUP BY host, source, d", (days[0],)).fetchall()
        open_alerts = dict(db.execute("SELECT host, COUNT(*) FROM alerts WHERE status IN ('new','investigating') GROUP BY host").fetchall())
    out: dict[str, dict] = {}
    for r in rows:
        d = out.setdefault(r["host"], {"host": r["host"], "kind": "Windows" if r["source"].startswith("windows") else "Linux",
                                       "days": dict.fromkeys(days, 0), "events": 0, "failures": 0, "last": r["last"]})
        if r["d"] in d["days"]:
            d["days"][r["d"]] += r["n"]
        d["events"] += r["n"]
        d["failures"] += r["bad"]
        d["last"] = max(d["last"], r["last"])
    for d in out.values():
        quiet = end - datetime.fromisoformat(d["last"])
        d["state"] = "active" if quiet < timedelta(hours=1) else "quiet" if quiet < timedelta(hours=24) else "silent"
        d["alerts"] = open_alerts.get(d["host"], 0)
        d["days"] = [{"day": k, "n": n} for k, n in d["days"].items()]
    return sorted(out.values(), key=lambda d: (-d["alerts"], d["host"]))


@app.get("/api/sessions")
def sessions(q: str | None = None):
    """Hangi hesap, nereden, hangi cihaza girmiş ya da girmeyi denemiş?"""
    sql = ("SELECT user, src_ip, host, SUM(event_type = 'auth_success') AS ok, SUM(event_type = 'auth_failure') AS bad, "
           "MIN(ts) AS first, MAX(ts) AS last FROM events WHERE event_type IN ('auth_success', 'auth_failure')")
    params = []
    if q:
        sql += " AND (user LIKE ? OR src_ip LIKE ? OR host LIKE ?)"; params = [f"%{q}%"] * 3
    with storage.session() as db:
        return storage.rows_to_dicts(db.execute(sql + " GROUP BY user, src_ip, host ORDER BY ok > 0 DESC, last DESC LIMIT 300", params))


def _cell(value) -> str:
    """Excel, = + - @ ile başlayan hücreyi formül sanıp çalıştırır. Log içeriğini saldırgan
    yazmış olabileceği için böyle hücrelerin başına tek tırnak koyarız (CSV injection koruması)."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


@app.get("/api/export/{what}.csv")
def export_csv(what: str):
    queries = {
        "loglar": "SELECT ts, host, event_type, user, src_ip, event_code, message FROM events ORDER BY ts DESC LIMIT 100000",
        "alarmlar": "SELECT first_seen, last_seen, severity, rule_id, title, user, src_ip, host, status, description "
                    "FROM alerts ORDER BY first_seen DESC"}
    if what not in queries:
        raise HTTPException(404, "Böyle bir dışa aktarım yok")
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";")   # Türkçe Excel noktalı virgül bekler
    with storage.session() as db:
        cur = db.execute(queries[what])
        writer.writerow([c[0] for c in cur.description])
        writer.writerows([_cell(v) for v in row] for row in cur)
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="camgoz-{what}.csv"'})


class HuntRequest(BaseModel):
    question: str


@app.get("/api/hunt/presets")
def hunt_presets():
    return list(analyst.PRESETS)


@app.post("/api/hunt")
def hunt(body: HuntRequest):
    if not body.question.strip():
        raise HTTPException(400, "Soru boş olamaz")
    return analyst.hunt(body.question)


@app.get("/api/rules")
def list_rules():
    with storage.session() as db:
        hits = dict(db.execute("SELECT rule_id, COUNT(*) FROM alerts GROUP BY rule_id").fetchall())
    items = [{"id": r.id, "title": r.title, "severity": r.severity, "tactic": r.tactic,
              "technique_id": r.technique_id, "technique": r.technique, "kind": "Korelasyon kuralı",
              "hits": hits.get(r.id, 0)} for r in rules.RULES]
    items.append({"id": "CG-ML1", "title": "Olağandışı kullanıcı davranışı (UEBA)", "severity": "medium/high",
                  "tactic": "Anomaly", "technique_id": None, "technique": "Isolation Forest",
                  "kind": "Makine öğrenmesi", "hits": hits.get("CG-ML1", 0)})
    return items


@app.post("/api/detect")
def detect():
    return engine.run()


app.mount("/", StaticFiles(directory=config.WEB_DIR, html=True), name="web")
