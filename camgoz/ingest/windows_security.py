"""
Windows Güvenlik (Security) olay günlüğü toplayıcısı.

Windows'un kendi aracı olan `wevtutil` ile olaylar XML olarak okunur.
Not: Security günlüğünü okumak için komut istemi **Yönetici olarak** açılmalıdır.

Toplanan Event ID'ler:
  4624  Başarılı oturum açma            4625  Başarısız oturum açma
  4720  Kullanıcı hesabı oluşturuldu    4728/4732/4756  Yetkili gruba üye eklendi
  1102  Güvenlik günlüğü temizlendi
"""

import platform
import socket
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

EVENT_MAP = {
    "4624": "auth_success",
    "4625": "auth_failure",
    "4720": "user_created",
    "4728": "group_member_added",
    "4732": "group_member_added",
    "4756": "group_member_added",
    "1102": "log_cleared",
}
# Kaydettiğimiz oturum tipleri. Servis (5) ve zamanlanmış görev (4) oturumları gürültü yaratır.
LOGON_TYPES = {"2": "bilgisayarın başında", "3": "ağ üzerinden", "7": "kilit ekranından",
               "10": "uzak masaüstüyle", "11": "bilgisayarın başında"}
# Windows'un kendi iç hesapları (pencere yöneticisi, yazı tipi servisi, SYSTEM ...)
SYSTEM_SIDS = ("S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-90-", "S-1-5-96-", "S-1-5-7")
# Normal girişi yürüten Windows parçaları. Bunların dışında bir program şifre sorduysa mesaja yazılır.
SYSTEM_APPS = {"svchost.exe", "lsass.exe", "winlogon.exe", "consent.exe", "services.exe"}
FAIL_REASONS = {"0xc000006a": "şifre yanlış", "0xc0000064": "böyle bir hesap yok",
                "0xc0000234": "hesap kilitli", "0xc0000072": "hesap devre dışı"}


def _data(event: ET.Element) -> dict:
    return {d.get("Name"): (d.text or "") for d in event.findall(".//e:EventData/e:Data", NS)}


def _userdata(event: ET.Element) -> dict:
    """1102 (log temizlendi) gibi olaylar verisini EventData yerine UserData'ya yazar.
    Alanları (SubjectUserName vb.) ad alanını yok sayıp yerel ada göre toplar."""
    ud = event.find("e:UserData", NS)
    if ud is None:
        return {}
    return {el.tag.split("}")[-1]: el.text for el in ud.iter() if el.text and el.text.strip()}


def _clean_ip(ip: str) -> str | None:
    return None if ip in ("", "-", "::1", "127.0.0.1") else ip


def parse_event_xml(xml_text: str) -> dict | None:
    ev = ET.fromstring(xml_text)
    sys = ev.find("e:System", NS)
    code = sys.findtext("e:EventID", namespaces=NS)
    event_type = EVENT_MAP.get(code)
    if not event_type:
        return None
    # SystemTime örn: 2026-12-23T08:12:33.1234567Z (7 haneli kesir, Python 6 hane bekler)
    raw_ts = sys.find("e:TimeCreated", NS).get("SystemTime").rstrip("Z")
    base, _, frac = raw_ts.partition(".")
    ts = datetime.fromisoformat(f"{base}.{(frac + '000000')[:6]}+00:00").astimezone()
    host = (sys.findtext("e:Computer", namespaces=NS) or socket.gethostname()).split(".")[0]
    # EventData ana kaynak; 1102 gibi olaylarda boş kalır, o zaman UserData'dan tamamlarız.
    d = {**_userdata(ev), **_data(ev)}

    if code in ("4624", "4625") and d.get("LogonType") not in LOGON_TYPES:
        return None
    if code == "4624" and (d.get("TargetUserSid", "").startswith(SYSTEM_SIDS)
                           or d.get("TargetUserName", "").endswith("$")):
        return None
    # Yönetici hesabı giriş yapınca Windows tek giriş için iki kayıt yazar: biri yönetici
    # yetkili (%%1842), biri normal (%%1843). Çift saymamak için normal olanı atlıyoruz.
    if (code == "4624" and d.get("ElevatedToken") == "%%1843"
            and d.get("TargetLinkedLogonId", "0x0") not in ("", "0x0")):
        return None

    # Bazı uygulamalar şifre sorunca Windows hedef hesabı "-" yazar, o zaman soran hesabı al
    user = next((u for u in (d.get("TargetUserName"), d.get("SubjectUserName")) if u and u != "-"), None)
    app = d.get("ProcessName", "").rsplit("\\", 1)[-1]
    via = f" ({app} içinden)" if app and app != "-" and app.lower() not in SYSTEM_APPS else ""
    how = LOGON_TYPES.get(d.get("LogonType"), "")
    reason = (FAIL_REASONS.get(d.get("SubStatus", "").lower())
              or FAIL_REASONS.get(d.get("Status", "").lower()) or "neden bilinmiyor")
    message = {
        "4624": f"Oturum açıldı, {how}",
        "4625": f"Oturum açma başarısız, {how}: {reason}{via}",
        "4720": f"{d.get('SubjectUserName')} yeni hesap oluşturdu: {d.get('TargetUserName')}",
        "1102": f"Güvenlik günlüğü {d.get('SubjectUserName', '?')} tarafından temizlendi",
    }.get(code, "")
    if event_type == "group_member_added":
        member = (d.get("MemberName") or "").split(",")[0].replace("CN=", "") or d.get("MemberSid")
        message = f"{member} → '{d.get('TargetUserName')}' grubuna eklendi ({d.get('SubjectUserName')})"
        user = member

    return {
        "ts": ts.isoformat(),
        "host": host,
        "source": "windows_security",
        "event_type": event_type,
        "user": user,
        "src_ip": _clean_ip(d.get("IpAddress", "")),
        "event_code": code,
        "message": message,
        "raw": xml_text[:4000],
        "record_id": int(sys.findtext("e:EventRecordID", "0", namespaces=NS)),
    }


def _decode(data: bytes) -> str:
    """wevtutil çıktısı Windows sürümüne göre UTF-16 ya da konsol kod sayfasında gelebilir."""
    if data[:2] == b"\xff\xfe" or data[1:2] == b"\x00":
        return data.decode("utf-16", "replace") if data[:2] == b"\xff\xfe" else data.decode("utf-16-le", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("oem" if platform.system() == "Windows" else "cp857", "replace")


def collect(max_events: int = 2000, after_record: int = 0) -> list[dict]:
    """Güvenlik günlüğünü okur. after_record verilirse sadece ondan sonraki kayıtları getirir."""
    if platform.system() != "Windows":
        raise RuntimeError("Windows olay günlüğü sadece Windows'ta okunabilir.")
    ids = " or ".join(f"EventID={i}" for i in EVENT_MAP)
    newer = f" and (EventRecordID>{int(after_record)})" if after_record else ""
    proc = subprocess.run(
        ["wevtutil", "qe", "Security", f"/q:*[System[({ids}){newer}]]", f"/c:{max_events}",
         "/rd:true", "/f:xml", "/uni:true"],
        capture_output=True, timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        raise PermissionError("Güvenlik günlüğü okunamadı. Camgöz'ü yönetici olarak başlat.")
    events = []
    for chunk in _decode(proc.stdout).split("</Event>"):
        start = chunk.find("<Event")
        if start < 0:
            continue
        try:
            ev = parse_event_xml(chunk[start:] + "</Event>")
        except (ET.ParseError, ValueError, AttributeError):
            continue
        if ev:
            events.append(ev)
    return events
