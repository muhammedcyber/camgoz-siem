"""
Kural tabanlı tespit (korelasyon) motoru.

Her kural:
  - Bir saldırı tekniğini tarif eder (MITRE ATT&CK ile eşleştirilmiş)
  - Olay listesine bakar ve eşleşen "kümeler" için alarm üretir

Kurallar bilinen saldırıları yakalar. Bilinmeyen/olağandışı davranışlar için
bkz. ueba.py (makine öğrenmesi).
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable

from .. import config


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    tactic: str
    technique_id: str
    technique: str
    detect: Callable[[list[dict]], list[dict]]


# --------------------------------------------------------------------------- #
# Yardımcılar
# --------------------------------------------------------------------------- #

def _t(e: dict) -> datetime:
    return e["_dt"]


def _origin(e: dict) -> str:
    """Denemenin geldiği yer: IP varsa IP, yoksa makinenin kendi ekranı."""
    return e["src_ip"] or f"{e['host']} (yerel ekran)"


def _clusters(events: list[dict], window: timedelta):
    """Zamana göre sıralı olayları, aralarında `window`'dan uzun boşluk
    olmayan gruplara (kümelere) ayırır."""
    cluster = []
    for e in events:
        if cluster and _t(e) - _t(cluster[-1]) > window:
            yield cluster
            cluster = []
        cluster.append(e)
    if cluster:
        yield cluster


def _max_in_window(events: list[dict], window: timedelta) -> int:
    """Kayan pencere: herhangi bir `window` süresi içindeki en yüksek olay sayısı."""
    best, left = 0, 0
    for right, e in enumerate(events):
        while _t(e) - _t(events[left]) > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def _alert(rule: "Rule", events: list[dict], description: str, key: str, **entities) -> dict:
    return {
        "rule_id": rule.id, "title": rule.title, "severity": rule.severity,
        "tactic": rule.tactic, "technique_id": rule.technique_id, "technique": rule.technique,
        "first_seen": events[0]["ts"], "last_seen": events[-1]["ts"],
        "evidence": [e["id"] for e in events],
        "description": description,
        "dedup_key": f"{rule.id}|{key}|{events[0]['ts']}",
        **entities,
    }


# --------------------------------------------------------------------------- #
# Kurallar
# --------------------------------------------------------------------------- #

def detect_brute_force(events):
    window = timedelta(minutes=config.BRUTE_FORCE_WINDOW_MIN)
    groups = defaultdict(list)
    for e in events:
        if e["event_type"] == "auth_failure":
            groups[(_origin(e), e["host"])].append(e)
    alerts = []
    for (origin, host), evs in groups.items():
        for c in _clusters(evs, window):
            peak = _max_in_window(c, window)
            if peak < config.BRUTE_FORCE_THRESHOLD:
                continue
            users = sorted({e["user"] for e in c if e["user"]})
            secs = max(1, int((_t(c[-1]) - _t(c[0])).total_seconds()))
            alerts.append(_alert(
                RULES_BY_ID["CG-001"], c,
                f"{origin} kaynağından {host} makinesine {secs // 60} dk {secs % 60} sn içinde {len(c)} "
                f"başarısız giriş denemesi yapıldı. "
                f"Denenen hesaplar: {', '.join(users[:6])}.",
                f"{origin}|{host}", src_ip=c[0]["src_ip"], host=host,
                user=users[0] if len(users) == 1 else None))
    return alerts


def detect_brute_force_success(events):
    window = timedelta(minutes=30)
    fails = defaultdict(list)
    alerts = []
    for e in events:
        ip = _origin(e)
        if e["event_type"] == "auth_failure":
            fails[ip].append(e)
        elif e["event_type"] == "auth_success":
            recent = [f for f in fails[ip] if _t(e) - _t(f) <= window]
            if len(recent) >= config.BRUTE_FORCE_THRESHOLD:
                alerts.append(_alert(
                    RULES_BY_ID["CG-002"], recent[-5:] + [e],
                    f"{ip} kaynağından son 30 dakikada {len(recent)} başarısız denemenin ardından "
                    f"'{e['user']}' hesabıyla {e['host']} makinesine giriş yapıldı. "
                    f"Hesap ele geçirilmiş olabilir.",
                    f"{ip}|{e['user']}|{e['host']}", src_ip=e["src_ip"], user=e["user"], host=e["host"]))
    return alerts


def detect_password_spray(events):
    window = timedelta(minutes=config.SPRAY_WINDOW_MIN)
    groups = defaultdict(list)
    for e in events:
        if e["event_type"] == "auth_failure" and e["src_ip"]:
            groups[e["src_ip"]].append(e)
    alerts = []
    for ip, evs in groups.items():
        for c in _clusters(evs, window):
            users = {e["user"] for e in c if e["user"]}
            # Spray'in imzası: çok sayıda farklı hesap, hesap başına az deneme
            if len(users) >= config.SPRAY_USER_THRESHOLD and len(c) / len(users) <= 2:
                hosts = sorted({e["host"] for e in c})
                alerts.append(_alert(
                    RULES_BY_ID["CG-003"], c,
                    f"{ip} adresi {len(users)} farklı hesaba hesap başına ortalama "
                    f"{len(c) / len(users):.1f} deneme yaptı (hedef: {', '.join(hosts)}). "
                    f"Hesap kilitlenmesinden kaçınan 'password spraying' davranışı.",
                    ip, src_ip=ip, host=hosts[0], user=None))
    return alerts


def detect_off_hours_login(events):
    start, end = config.OFF_HOURS
    groups = defaultdict(list)
    for e in events:
        if (e["event_type"] == "auth_success" and e["user"]
                and not e["user"].startswith("svc_") and start <= _t(e).hour < end):
            groups[(e["user"], _t(e).date())].append(e)
    alerts = []
    for (user, day), evs in groups.items():
        hosts = sorted({e["host"] for e in evs})
        ips = sorted({e["src_ip"] for e in evs if e["src_ip"]})
        alerts.append(_alert(
            RULES_BY_ID["CG-004"], evs,
            f"'{user}' hesabı mesai dışında ({_t(evs[0]):%H:%M}) {len(hosts)} makineye giriş yaptı: "
            f"{', '.join(hosts)}. Kaynak: {', '.join(ips) or 'yerel ekran'}.",
            f"{user}|{day}", user=user, src_ip=ips[0] if ips else None, host=hosts[0]))
    return alerts


def detect_new_privileged_account(events):
    created = {}
    alerts = []
    for e in events:
        if e["event_type"] == "user_created" and e["user"]:
            created[(e["host"], e["user"])] = e
        elif e["event_type"] == "group_member_added" and e["user"]:
            c = created.get((e["host"], e["user"]))
            if c and _t(e) - _t(c) <= timedelta(minutes=30):
                gap = int((_t(e) - _t(c)).total_seconds())
                alerts.append(_alert(
                    RULES_BY_ID["CG-005"], [c, e],
                    f"'{e['user']}' hesabı {e['host']} üzerinde oluşturuldu ve {gap // 60} dk {gap % 60} sn "
                    f"sonra yetkili bir gruba eklendi. Saldırganların kalıcılık (arka kapı) için "
                    f"kullandığı tipik bir örüntü. Detay: {e['message']}",
                    f"{e['host']}|{e['user']}", user=e["user"], host=e["host"], src_ip=e["src_ip"]))
    return alerts


def detect_log_cleared(events):
    return [
        _alert(RULES_BY_ID["CG-006"], [e],
               f"{e['host']} üzerinde güvenlik günlüğü temizlendi. Saldırganlar izlerini silmek için "
               f"bu adımı kullanır; olay öncesi ve sonrası mutlaka incelenmeli. {e['message']}",
               e["host"], user=e["user"], host=e["host"], src_ip=e["src_ip"])
        for e in events if e["event_type"] == "log_cleared"
    ]


def detect_external_session_sudo(events):
    last_login = {}
    alerts = []
    for e in events:
        if e["event_type"] == "auth_success" and e["user"]:
            last_login[(e["host"], e["user"])] = e
        elif e["event_type"] == "privilege_escalation" and e["user"]:
            login = last_login.get((e["host"], e["user"]))
            if (login and login["src_ip"] and not config.is_internal(login["src_ip"])
                    and _t(e) - _t(login) <= timedelta(minutes=60)):
                alerts.append(_alert(
                    RULES_BY_ID["CG-007"], [login, e],
                    f"'{e['user']}' kullanıcısı dış ağdan ({login['src_ip']}) açılan bir oturumda root "
                    f"yetkisi aldı. Komut: {e['message'].split('COMMAND=')[-1]}",
                    f"{e['host']}|{e['user']}", user=e["user"], host=e["host"], src_ip=login["src_ip"]))
    return alerts


def detect_port_scan(events):
    """Bir kaynaktan kısa sürede çok sayıda FARKLI port engellendiyse = port taraması (keşif)."""
    window = timedelta(minutes=config.PORT_SCAN_WINDOW_MIN)
    groups = defaultdict(list)
    for e in events:
        if e["event_type"] == "firewall_block" and e["src_ip"]:
            groups[(e["src_ip"], e["host"])].append(e)
    alerts = []
    for (ip, host), evs in groups.items():
        for c in _clusters(evs, window):
            ports = sorted({e["dst_port"] for e in c if e.get("dst_port")}, key=int)
            if len(ports) < config.PORT_SCAN_THRESHOLD:
                continue
            secs = max(1, int((_t(c[-1]) - _t(c[0])).total_seconds()))
            alerts.append(_alert(
                RULES_BY_ID["CG-008"], c,
                f"{ip} adresi {host} makinesinde {secs // 60} dk {secs % 60} sn içinde "
                f"{len(ports)} farklı portu yokladı; güvenlik duvarı engelledi. "
                f"Bu bir port taramasıdır — saldırının keşif (recon) adımı. "
                f"Örnek portlar: {', '.join(ports[:8])}.",
                f"{ip}|{host}", src_ip=ip, host=host))
    return alerts


def detect_recon_then_attack(events):
    """Aynı IP önce port taradı, sonra giriş denedi → izole olay değil, hedefli saldırı (korelasyon).
    Her tarama oturumunu AYRI ele alır: aynı IP birden çok kez tararsa, saldırı hangi
    taramadan sonra geldiyse o taramayla eşleşir. (Aksi halde pencere hep ilk taramadan
    başlar, geçmişte kalır ve sonraki saldırıları kaçırır.)"""
    window = timedelta(minutes=config.CORRELATE_WINDOW_MIN)
    scan_window = timedelta(minutes=config.PORT_SCAN_WINDOW_MIN)
    by_ip = defaultdict(lambda: {"scan": [], "login": []})
    for e in events:
        if not e["src_ip"]:
            continue
        if e["event_type"] == "firewall_block" and e.get("dst_port"):
            by_ip[e["src_ip"]]["scan"].append(e)
        elif e["event_type"] in ("auth_failure", "auth_success"):
            by_ip[e["src_ip"]]["login"].append(e)
    alerts = []
    for ip, groups in by_ip.items():
        logins = sorted(groups["login"], key=_t)
        if not logins:
            continue
        for cluster in _clusters(sorted(groups["scan"], key=_t), scan_window):
            ports = {e["dst_port"] for e in cluster}
            if len(ports) < config.PORT_SCAN_THRESHOLD:     # önce: bu oturum gerçekten tarama mı?
                continue
            t0 = _t(cluster[0])                             # bu tarama oturumunun başladığı an
            after = [e for e in logins if t0 <= _t(e) <= t0 + window]   # sonra: pencerede giriş var mı?
            if not after:
                continue
            host = after[0]["host"]
            gap = int((_t(after[-1]) - t0).total_seconds())
            alerts.append(_alert(
                RULES_BY_ID["CG-009"], cluster[:1] + after,
                f"{ip} adresi önce {len(ports)} portu taradı, ardından {gap // 60} dk {gap % 60} sn içinde "
                f"{host} makinesine {len(after)} giriş denemesi yaptı. Bu izole bir olay değil — "
                f"aynı saldırganın keşiften saldırıya geçtiği hedefli bir girişimdir.",
                ip, src_ip=ip, host=host))
    return alerts


def detect_lateral_movement(events):
    """Tek bir iç kaynak kısa sürede birden çok makineye BAŞARIYLA girdi → ağda yayılma."""
    window = timedelta(minutes=config.LATERAL_WINDOW_MIN)
    by_ip = defaultdict(list)
    for e in events:
        if e["event_type"] == "auth_success" and e["src_ip"] and config.is_internal(e["src_ip"]):
            by_ip[e["src_ip"]].append(e)
    alerts = []
    for ip, evs in by_ip.items():
        for c in _clusters(evs, window):
            hosts = sorted({e["host"] for e in c})
            if len(hosts) < config.LATERAL_HOST_THRESHOLD:  # en az 2 farklı makine
                continue
            users = sorted({e["user"] for e in c if e["user"]})
            alerts.append(_alert(
                RULES_BY_ID["CG-010"], c,
                f"{ip} iç ağ adresi kısa sürede {len(hosts)} farklı makineye başarıyla girdi "
                f"({', '.join(hosts)}). Normalde bir kaynak tek sunucuya bağlanır; birden çok "
                f"makineye atlaması ağda yayılma (lateral movement) işaretidir. "
                f"Kullanılan hesap(lar): {', '.join(users) or 'bilinmiyor'}.",
                f"{ip}|{'|'.join(hosts)}", src_ip=ip, host=hosts[0]))
    return alerts


RULES = [
    Rule("CG-001", "Kaba kuvvet (brute-force) saldırısı", "high",
         "Credential Access", "T1110.001", "Password Guessing", detect_brute_force),
    Rule("CG-002", "Kaba kuvvet sonrası başarılı giriş", "critical",
         "Initial Access", "T1078", "Valid Accounts", detect_brute_force_success),
    Rule("CG-003", "Parola püskürtme (password spraying)", "high",
         "Credential Access", "T1110.003", "Password Spraying", detect_password_spray),
    Rule("CG-004", "Mesai dışı oturum açma", "medium",
         "Initial Access", "T1078", "Valid Accounts", detect_off_hours_login),
    Rule("CG-005", "Yeni hesap yetkili gruba eklendi", "critical",
         "Persistence", "T1098", "Account Manipulation", detect_new_privileged_account),
    Rule("CG-006", "Güvenlik günlüğü temizlendi", "critical",
         "Defense Evasion", "T1070.001", "Clear Windows Event Logs", detect_log_cleared),
    Rule("CG-007", "Dış ağ oturumunda root yetkisi", "high",
         "Privilege Escalation", "T1548.003", "Sudo and Sudo Caching", detect_external_session_sudo),
    Rule("CG-008", "Port taraması (çok sayıda engellenen bağlantı)", "medium",
         "Reconnaissance", "T1595", "Active Scanning", detect_port_scan),
    Rule("CG-009", "Keşiften saldırıya geçiş (korelasyon)", "high",
         "Initial Access", "T1133", "External Remote Services", detect_recon_then_attack),
    Rule("CG-010", "Ağda yayılma (çok makineye giriş)", "high",
         "Lateral Movement", "T1021.004", "Remote Services: SSH", detect_lateral_movement),
]
RULES_BY_ID = {r.id: r for r in RULES}
