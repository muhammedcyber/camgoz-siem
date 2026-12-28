"""
Demo veri üreticisi.

Küçük bir şirket ağının son 7 gününü simüle eder:
  - Normal mesai trafiği (çalışanlar 08:30-18:30 arası sunuculara bağlanır)
  - İnternetten gelen sürekli "arka plan gürültüsü" (botların rastgele SSH denemeleri)
  - Dün gece yaşanan, birbirine bağlı 4 saldırı senaryosu

Linux olayları gerçek auth.log satırları olarak üretilir ve gerçek ayrıştırıcıdan
geçirilir; böylece demo ile canlı veri aynı yoldan işlenir.
"""

import random
from datetime import datetime, timedelta

from .linux_auth import parse_line

RNG = random.Random(1337)

EMPLOYEES = {
    # kullanıcı: (iş istasyonu IP, eriştiği sunucular)
    "elif.k":  ("10.0.10.21", ["web-01", "app-01"]),
    "ahmet.k": ("10.0.10.34", ["db-01"]),
    "elif.k":  ("10.0.10.42", ["app-01"]),
    "mert.y":  ("10.0.10.55", ["web-01", "db-01"]),
    "ayse.t":  ("10.0.10.63", ["app-01"]),
    "admin":   ("10.0.10.5",  ["web-01", "db-01", "app-01"]),
    "burak.s": ("10.0.10.71", ["app-01"]),
    "zeynep.a": ("10.0.10.77", ["web-01"]),
    "can.d":   ("10.0.10.82", ["db-01", "app-01"]),
    "selin.o": ("10.0.10.88", ["app-01"]),
    "emre.b":  ("10.0.10.93", ["web-01", "app-01"]),
    "deploy":  ("10.0.20.10", ["web-01"]),
}
# Otomasyon hesapları: CI/CD sunucusu her 30 dakikada bir web-01'e bağlanır
SERVICE_ACCOUNTS = {"svc_ci": ("10.0.20.10", "web-01"), "svc_monitor": ("10.0.20.15", "db-01")}
LINUX_HOSTS = {"web-01", "db-01", "app-01", "vpn-gw"}
NOISE_IPS = [f"{RNG.randint(31, 223)}.{RNG.randint(0, 255)}.{RNG.randint(0, 255)}.{RNG.randint(1, 254)}"
             for _ in range(600)]
NOISE_USERS = ["root", "admin", "test", "ubuntu", "oracle", "pi", "user", "git", "postgres", "guest"]


def _syslog(ts: datetime, host: str, prog: str, msg: str) -> dict:
    line = f"{ts.strftime('%b')} {ts.day:>2} {ts.strftime('%H:%M:%S')} {host} {prog}[{RNG.randint(900, 65000)}]: {msg}"
    ev = parse_line(line, year=ts.year)
    ev["ts"] = ts.isoformat()
    return ev


def _ssh_fail(ts, host, user, ip, invalid=False):
    who = f"invalid user {user}" if invalid else user
    return _syslog(ts, host, "sshd", f"Failed password for {who} from {ip} port {RNG.randint(30000, 65000)} ssh2")


def _ssh_ok(ts, host, user, ip, method="publickey"):
    return _syslog(ts, host, "sshd", f"Accepted {method} for {user} from {ip} port {RNG.randint(30000, 65000)} ssh2")


def _win(ts, host, code, event_type, user, msg, ip=None):
    return {"ts": ts.isoformat(), "host": host, "source": "windows_security", "event_type": event_type,
            "user": user, "src_ip": ip, "event_code": code, "message": msg, "raw": None}


def _login(ts, host, user, ip, fail=False):
    if host in LINUX_HOSTS:
        return _ssh_fail(ts, host, user, ip) if fail else _ssh_ok(ts, host, user, ip)
    if fail:
        return _win(ts, host, "4625", "auth_failure", user, "Oturum açma başarısız, ağ üzerinden: şifre yanlış", ip)
    return _win(ts, host, "4624", "auth_success", user, "Oturum açıldı, ağ üzerinden", ip)


def _normal_traffic(start: datetime, end: datetime) -> list[dict]:
    events = []
    day = start.replace(hour=0, minute=0, second=0, microsecond=0)
    while day < end:
        weekend = day.weekday() >= 5
        for user, (ip, host) in SERVICE_ACCOUNTS.items():
            for slot in range(48):
                ts = day + timedelta(minutes=slot * 30 + RNG.randint(0, 2), seconds=RNG.randint(0, 59))
                if ts < end:
                    events.append(_ssh_ok(ts, host, user, ip))
        for user, (ip, servers) in EMPLOYEES.items():
            # Mesai içi oturumlar; hafta sonu sadece admin bakım yapar
            if weekend and user != "admin":
                continue
            sessions = RNG.randint(1, 2) if weekend else RNG.randint(2, 5)
            for _ in range(sessions):
                ts = day + timedelta(hours=8.5 + RNG.random() * 10)
                host = RNG.choice(servers if user == "deploy" else servers + ["dc-01"])
                if ts >= end:
                    continue
                if RNG.random() < 0.12:   # ara sıra yanlış şifre (insan hatası)
                    events.append(_login(ts - timedelta(seconds=RNG.randint(5, 40)), host, user, ip, fail=True))
                events.append(_login(ts, host, user, ip))
                if user in ("admin", "mert.y") and host in LINUX_HOSTS and RNG.random() < 0.4:
                    events.append(_syslog(ts + timedelta(minutes=RNG.randint(1, 20)), host, "sudo",
                                          f"   {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; "
                                          f"COMMAND=/usr/bin/systemctl restart nginx"))
        # İnternet gürültüsü: botlar 7/24 SSH kapısını yoklar (eşiğin altında kalır)
        for hour in range(24):
            for _ in range(RNG.randint(1, 4)):
                ts = day + timedelta(hours=hour, minutes=RNG.randint(0, 59), seconds=RNG.randint(0, 59))
                if ts >= end:
                    continue
                ip = RNG.choice(NOISE_IPS)
                target = RNG.choice(["web-01", "web-01", "vpn-gw"])
                for i in range(RNG.randint(1, 4)):
                    events.append(_ssh_fail(ts + timedelta(seconds=i * RNG.randint(4, 12)), target,
                                            RNG.choice(NOISE_USERS), ip, invalid=True))
        day += timedelta(days=1)
    return events


def _attack_scenarios(night: datetime) -> list[dict]:
    ev = []
    t = night.replace(hour=2, minute=7, second=3)

    # --- Senaryo 1: SSH brute-force → başarılı giriş → yetki yükseltme → kalıcılık
    attacker = "185.220.101.47"
    for i in range(52):
        user = ["root", "admin", "deploy", "ubuntu"][i % 4]
        ev.append(_ssh_fail(t + timedelta(seconds=i * 4.6), "web-01", user, attacker,
                            invalid=user in ("admin", "ubuntu")))
    t_in = t + timedelta(seconds=52 * 4.6 + 9)
    ev.append(_ssh_ok(t_in, "web-01", "deploy", attacker, method="password"))
    ev.append(_syslog(t_in + timedelta(minutes=2, seconds=14), "web-01", "sudo",
                      "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash"))
    ev.append(_syslog(t_in + timedelta(minutes=4, seconds=2), "web-01", "useradd",
                      "new user: name=sysupdate, UID=1003, GID=1003, home=/home/sysupdate, shell=/bin/bash"))
    ev.append(_syslog(t_in + timedelta(minutes=4, seconds=31), "web-01", "usermod",
                      "add 'sysupdate' to group 'sudo'"))

    # --- Senaryo 2: VPN'e password spray (her kullanıcıya tek deneme, kilitlenmemek için)
    sprayer = "45.155.205.12"
    targets = list(EMPLOYEES) + ["burak.s", "zeynep.a", "can.d", "selin.o", "hr", "finance", "it.destek", "muhasebe"]
    t = night.replace(hour=2, minute=41, second=12)
    for i, user in enumerate(targets):
        ev.append(_ssh_fail(t + timedelta(seconds=i * 47), "vpn-gw", user, sprayer,
                            invalid=user not in EMPLOYEES))

    # --- Senaryo 3: ahmet.k hesabı gece 3'te alışılmadık bir IP'den 4 sunucuya giriyor
    rogue_ip = "10.0.30.77"
    t = night.replace(hour=3, minute=24, second=40)
    ev.append(_login(t - timedelta(seconds=20), "db-01", "ahmet.k", rogue_ip, fail=True))
    for i, host in enumerate(["db-01", "app-01", "web-01", "dc-01"]):
        ev.append(_login(t + timedelta(minutes=i * 4 + RNG.randint(0, 2)), host, "ahmet.k", rogue_ip))

    # --- Senaryo 4: Domain Controller'da arka kapı hesap + iz silme
    t = night.replace(hour=3, minute=52, second=8)
    ev.append(_win(t, "dc-01", "4720", "user_created", "svc_backup",
                   "ahmet.k yeni hesap oluşturdu: svc_backup", rogue_ip))
    ev.append(_win(t + timedelta(minutes=1, seconds=47), "dc-01", "4728", "group_member_added", "svc_backup",
                   "svc_backup → 'Domain Admins' grubuna eklendi (ahmet.k)", rogue_ip))
    ev.append(_win(t + timedelta(minutes=13), "dc-01", "1102", "log_cleared", "ahmet.k",
                   "Güvenlik günlüğü ahmet.k tarafından temizlendi", rogue_ip))
    return ev


def generate(days: int = 7, seed: int = 1337) -> list[dict]:
    RNG.seed(seed)   # aynı seed her seferinde aynı demoyu üretir
    now = datetime.now().astimezone().replace(microsecond=0)
    # Saldırılar "en son geçen gece" yaşanmış olsun
    night = now if now.hour >= 5 else now - timedelta(days=1)
    night = night.replace(hour=0, minute=0, second=0)
    events = _normal_traffic(now - timedelta(days=days), now)
    events += [e for e in _attack_scenarios(night) if datetime.fromisoformat(e["ts"]) <= now]
    for e in events:
        e["ts"] = datetime.fromisoformat(e["ts"]).replace(microsecond=0).isoformat()
    events.sort(key=lambda e: e["ts"])
    return events
