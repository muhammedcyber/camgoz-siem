"""
Linux kimlik doğrulama logu (/var/log/auth.log, /var/log/secure) ayrıştırıcısı.

Ham satır:
  Dec 23 02:10:11 web-01 sshd[1234]: Failed password for root from 185.220.101.47 port 51234 ssh2
Normalize edilmiş olay:
  {ts, host: web-01, event_type: auth_failure, user: root, src_ip: 185.220.101.47, ...}
"""

import re
from datetime import datetime
from pathlib import Path

# Klasik syslog başlığı (Dec 23 02:10:11 host prog[pid]: mesaj)
SYSLOG = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<prog>[\w\-./]+)(?:\[\d+\])?:\s(?P<msg>.*)$"
)
# Yeni sistemlerdeki ISO başlık (2026-12-23T02:10:11.123+03:00 host prog[pid]: mesaj)
ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+(?:[+-]\d{2}:?\d{2}|Z)?)\s"
    r"(?P<host>\S+)\s(?P<prog>[\w\-./]+)(?:\[\d+\])?:\s(?P<msg>.*)$"
)

# (desen, olay tipi) eşleştirmeleri - sıra önemli
PATTERNS = [
    (re.compile(r"Failed (?:password|publickey) for invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"),
     "auth_failure", "invalid_user"),
    (re.compile(r"Failed (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"),
     "auth_failure", "failed_password"),
    (re.compile(r"Accepted (?P<method>\w+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"),
     "auth_success", "accepted"),
    # Makinenin kendi ekranından girişler (masaüstü, konsol, sudo/su şifresi). IP'leri yoktur.
    (re.compile(r"pam_unix\((?:sudo|su|su-l|login|gdm-password|lightdm|sddm):auth\): "
                r"authentication failure;.*\buser=(?P<user>\S+)"),
     "auth_failure", "local_auth_failure"),
    (re.compile(r"pam_unix\((?:login|gdm-password|lightdm|sddm):session\): "
                r"session opened for user (?P<user>[^\s(]+)"),
     "auth_success", "local_session"),
    # Yanlış şifreli sudo satırında "3 incorrect password attempts" yazar; o yetki almak değildir.
    (re.compile(r"^\s*(?P<user>\S+) : (?:TTY|PWD)=.*USER=root ; .*?COMMAND=(?P<cmd>.+)$"),
     "privilege_escalation", "sudo"),
    (re.compile(r"new user: name=(?P<user>[^,\s]+)"),
     "user_created", "useradd"),
    # usermod aynı işlem için iki satır yazar: "to group 'sudo'" ve "to shadow group 'sudo'".
    # Çift saymamak için yalnızca ilkini (shadow olmayanı) alıyoruz.
    (re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>sudo|wheel|admin|root)'"),
     "group_member_added", "usermod"),
    (re.compile(r"user (?P<user>\S+) added by \S+ to group (?P<group>sudo|wheel|admin|root)\b"),
     "group_member_added", "gpasswd"),
    # Güvenlik duvarının (ufw) engellediği bağlantılar. Çekirdek bunları "[UFW BLOCK] ... SRC=.. DPT=.." diye yazar.
    (re.compile(r"\[UFW BLOCK\].*?\bSRC=(?P<ip>[\d.]+)"),
     "firewall_block", "ufw_block"),
]

# Sık görülen kapı (port) numaralarının insan okur adı
PORTS = {"22": "SSH", "21": "FTP", "23": "Telnet", "25": "SMTP", "53": "DNS", "80": "HTTP",
         "443": "HTTPS", "445": "SMB", "3306": "MySQL", "3389": "uzak masaüstü", "5514": "syslog"}


def _firewall_message(ip: str, msg: str) -> str:
    dpt = re.search(r"\bDPT=(\d+)", msg)
    proto = re.search(r"\bPROTO=(\w+)", msg)
    port = dpt.group(1) if dpt else None
    if port:
        svc = PORTS.get(port)
        hedef = f"{svc} servisi (port {port})" if svc else f"port {port}"
    else:
        hedef = proto.group(1) if proto else "bilinmeyen hedef"
    return f"Güvenlik duvarı {ip} adresinden gelen bağlantıyı engelledi — {hedef}"


def _timestamp(m: re.Match, year: int) -> str:
    if "ts" in m.groupdict() and m.group("ts"):
        return datetime.fromisoformat(m.group("ts").replace("Z", "+00:00")).astimezone().isoformat()
    # Klasik syslog'da yıl yazmaz, içinde bulunulan yılı varsayarız.
    dt = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    return dt.astimezone().isoformat()


def parse_line(line: str, year: int | None = None) -> dict | None:
    line = line.rstrip("\n")
    head = ISO.match(line) or SYSLOG.match(line)
    if not head:
        return None
    msg = head["msg"]
    for pattern, event_type, code in PATTERNS:
        m = pattern.search(msg)
        if not m:
            continue
        g = m.groupdict()
        message = msg.strip()
        dst_port = None
        if code == "ufw_block":
            message = _firewall_message(g.get("ip"), msg)
            m_port = re.search(r"\bDPT=(\d+)", msg)   # engellenen hedef port (DPT = destination port)
            dst_port = m_port.group(1) if m_port else None
        return {
            "ts": _timestamp(head, year or datetime.now().year),
            "host": head["host"],
            "source": "linux_auth",
            "event_type": event_type,
            "user": g.get("user"),
            "src_ip": g.get("ip"),
            "event_code": code,
            "message": message,
            "dst_port": dst_port,
            "raw": line,
        }
    return None


REPEATED = re.compile(r"message repeated (\d+) times: \[ ?(.*?)\]$")


def parse_events(line: str, year: int | None = None) -> list[dict]:
    """Bir satırdan bir ya da daha fazla olay üretir.
    syslog art arda gelen aynı satırları 'message repeated 3 times: [ ... ]' diye kısaltır;
    açmazsak brute-force denemelerini eksik sayarız."""
    ev = parse_line(line, year)
    if not ev:
        return []
    rep = REPEATED.search(line.strip())
    if not rep:
        return [ev]
    return [{**ev, "message": rep[2], "repeat_no": i} for i in range(min(int(rep[1]), 1000))]


def parse_file(path: str | Path) -> list[dict]:
    events = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            events += parse_events(line)
    return events
