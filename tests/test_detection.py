"""Birim testleri.  Çalıştırmak için:  py -m pytest -q"""

from datetime import datetime, timedelta

import pytest

from camgoz import cases, config, storage
from camgoz.ai import analyst
from camgoz.detection import engine
from camgoz.ai.analyst import validate_sql
from camgoz.detection import rules
from camgoz.ingest.linux_auth import parse_events, parse_line
from camgoz.ingest.live import parse_syslog
from camgoz.ingest.windows_security import parse_event_xml

T0 = datetime(2026, 12, 23, 2, 0, 0).astimezone()


def ev(i, minutes, event_type, user=None, ip=None, host="web-01", message="", port=None):
    ts = T0 + timedelta(minutes=minutes)
    return {"id": i, "ts": ts.isoformat(), "_dt": ts, "host": host, "event_type": event_type,
            "user": user, "src_ip": ip, "message": message, "dst_port": port}


# ---------------- Ayrıştırıcı ----------------

@pytest.mark.parametrize("line, etype, user, ip", [
    ("Dec 23 02:10:11 web-01 sshd[1234]: Failed password for root from 185.220.101.47 port 51234 ssh2",
     "auth_failure", "root", "185.220.101.47"),
    ("Dec 23 02:10:12 web-01 sshd[1234]: Failed password for invalid user oracle from 1.2.3.4 port 22 ssh2",
     "auth_failure", "oracle", "1.2.3.4"),
    ("Dec  3 09:00:01 web-01 sshd[99]: Accepted publickey for elif.k from 10.0.10.21 port 5000 ssh2",
     "auth_success", "elif.k", "10.0.10.21"),
    ("2026-12-23T02:13:25.123456+03:00 web-01 sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash",
     "privilege_escalation", "deploy", None),
    ("Dec 23 02:15:13 web-01 useradd[700]: new user: name=sysupdate, UID=1003, GID=1003",
     "user_created", "sysupdate", None),
])
def test_parse_line(line, etype, user, ip):
    e = parse_line(line, year=2026)
    assert e["event_type"] == etype and e["user"] == user and e["src_ip"] == ip


def test_parse_ignores_noise():
    assert parse_line("Dec 23 02:10:11 web-01 CRON[1]: pam_unix(cron:session): session opened") is None


# ---------------- Kurallar ----------------

def test_brute_force_and_success():
    events = [ev(i, i * 0.2, "auth_failure", "root", "6.6.6.6") for i in range(15)]
    events.append(ev(99, 4, "auth_success", "deploy", "6.6.6.6"))
    assert len(rules.detect_brute_force(events)) == 1
    assert len(rules.detect_brute_force_success(events)) == 1


def test_brute_force_below_threshold():
    events = [ev(i, i * 3, "auth_failure", "root", "6.6.6.6") for i in range(8)]
    assert rules.detect_brute_force(events) == []


def test_password_spray():
    events = [ev(i, i, "auth_failure", f"user{i}", "7.7.7.7", host="vpn-gw") for i in range(8)]
    hits = rules.detect_password_spray(events)
    assert len(hits) == 1 and hits[0]["src_ip"] == "7.7.7.7"


def test_new_privileged_account():
    events = [ev(1, 0, "user_created", "backdoor", host="dc-01"),
              ev(2, 2, "group_member_added", "backdoor", host="dc-01")]
    assert len(rules.detect_new_privileged_account(events)) == 1


def test_off_hours_ignores_service_accounts():
    events = [ev(1, 30, "auth_success", "svc_ci", "10.0.20.10")]
    assert rules.detect_off_hours_login(events) == []


# ---------------- AI güvenlik kontrolü (SQL guard) ----------------

@pytest.mark.parametrize("sql", [
    "DELETE FROM events",
    "SELECT 1; DROP TABLE events",
    "SELECT * FROM events -- yorum",
    "PRAGMA table_info(events)",
    "WITH x AS (SELECT 1) INSERT INTO alerts VALUES (1)",
])
def test_sql_guard_blocks(sql):
    with pytest.raises(ValueError):
        validate_sql(sql)


def test_sql_guard_allows_select():
    assert validate_sql("```sql\nSELECT user, COUNT(*) FROM events GROUP BY user;\n```").startswith("SELECT")


# ---------------- Canlı akış ----------------

def test_local_logins_are_parsed():
    e = parse_line("Dec 23 12:00:00 ubuntu sudo[9]: pam_unix(sudo:auth): authentication failure; logname=elif "
                   "uid=1000 euid=0 tty=/dev/pts/0 ruser=elif rhost=  user=elif", year=2026)
    assert (e["event_type"], e["user"], e["src_ip"]) == ("auth_failure", "elif", None)


def test_failed_sudo_is_not_privilege_escalation():
    assert parse_line("Dec 23 12:00:00 ubuntu sudo[9]:     elif : 3 incorrect password attempts ; TTY=pts/0 ; "
                      "PWD=/home/elif ; USER=root ; COMMAND=/usr/bin/apt update", year=2026) is None


def test_repeated_message_counts_every_attempt():
    evs = parse_events("Dec 23 12:00:00 ubuntu sshd[9]: message repeated 5 times: [ Failed password for elif "
                       "from 192.168.56.102 port 41000 ssh2]", year=2026)
    assert len(evs) == 5


def test_syslog_packet():
    host, evs = parse_syslog(b"<86>Dec 23 12:00:00 ubuntu sshd-session[9]: Accepted password for elif "
                             b"from 192.168.56.102 port 41000 ssh2")
    assert host == "ubuntu" and evs[0]["event_type"] == "auth_success"
    assert parse_syslog(b"\xff\x00 bozuk paket") == (None, [])


def test_same_log_is_stored_once(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    storage.init_db(mode="live")
    line = "Dec 23 02:10:11 web-01 sshd[1]: Failed password for root from 185.220.101.47 port 51234 ssh2"
    assert storage.insert_events(parse_events(line, 2026), "live") == 1
    assert storage.insert_events(parse_events(line, 2026), "live") == 0


def test_brute_force_on_local_screen():
    events = [ev(i, i * 0.1, "auth_failure", "elif", None, host="PC") for i in range(12)]
    assert rules.detect_brute_force(events)[0]["src_ip"] is None


def test_local_sudo_is_not_external():
    events = [ev(1, 0, "auth_success", "elif", None), ev(2, 1, "privilege_escalation", "elif", None)]
    assert rules.detect_external_session_sudo(events) == []


def test_usermod_group_add_counted_once():
    # usermod aynı işlem için iki satır yazar; sadece "group" olanı sayılır, "shadow group" atlanır
    e = parse_line("Dec 23 23:12:26 ubuntu-lab usermod[9]: add 'sysupdate' to group 'sudo'", 2026)
    assert e and e["event_type"] == "group_member_added" and e["user"] == "sysupdate"
    assert parse_line("Dec 23 23:12:26 ubuntu-lab usermod[9]: add 'sysupdate' to shadow group 'sudo'", 2026) is None


WIN = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>{code}</EventID>
<TimeCreated SystemTime='2026-12-23T08:12:33.1234567Z'/><EventRecordID>77</EventRecordID><Computer>PC</Computer></System>
<EventData><Data Name='TargetUserSid'>{sid}</Data><Data Name='TargetUserName'>{user}</Data><Data Name='LogonType'>2</Data>
<Data Name='SubStatus'>0xc0000064</Data><Data Name='IpAddress'>::1</Data></EventData></Event>"""


def test_windows_events():
    e = parse_event_xml(WIN.format(code=4625, sid="S-1-0-0", user="deneme"))
    assert e["event_type"] == "auth_failure" and e["record_id"] == 77 and "böyle bir hesap yok" in e["message"]
    assert parse_event_xml(WIN.format(code=4624, sid="S-1-5-90-0-1", user="DWM-1")) is None


def _win(code, **fields):
    data = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in fields.items())
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<EventID>{code}</EventID><TimeCreated SystemTime='2026-12-23T08:12:33.1234567Z'/>"
            f"<EventRecordID>1</EventRecordID><Computer>PC</Computer></System><EventData>{data}</EventData></Event>")


def test_admin_logon_is_counted_once():
    base = {"TargetUserSid": "S-1-5-21-1", "TargetUserName": "elif", "LogonType": 11}
    assert parse_event_xml(_win(4624, **base, ElevatedToken="%%1842", TargetLinkedLogonId="0xa1"))
    assert parse_event_xml(_win(4624, **base, ElevatedToken="%%1843", TargetLinkedLogonId="0xa2")) is None
    # Yönetici olmayan hesabın tek kaydı vardır, o atlanmamalı
    assert parse_event_xml(_win(4624, **base, ElevatedToken="%%1843", TargetLinkedLogonId="0x0"))


def test_password_asked_by_an_app():
    e = parse_event_xml(_win(4625, SubjectUserName="elif", TargetUserName="-", LogonType=2, SubStatus="0xc000006a",
                             ProcessName="C:\\Program Files\\Edge\\msedge.exe"))
    assert e["user"] == "elif" and "msedge.exe içinden" in e["message"]


def test_log_cleared_reads_account_from_userdata():
    # 1102, verisini EventData yerine UserData/LogFileCleared'a yazar; hesabı oradan okumalıyız
    xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           "<EventID>1102</EventID><TimeCreated SystemTime='2026-12-23T20:15:41.1234567Z'/>"
           "<EventRecordID>5512</EventRecordID><Computer>PC</Computer></System>"
           "<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
           "<SubjectUserName>elif</SubjectUserName></LogFileCleared></UserData></Event>")
    e = parse_event_xml(xml)
    assert e["event_type"] == "log_cleared" and e["user"] == "elif" and "elif tarafından" in e["message"]


def test_alarms_of_one_attack_become_one_case():
    def al(i, minute, ip, user, host, rule):
        ts = (T0 + timedelta(minutes=minute)).isoformat()
        return dict(id=i, first_seen=ts, last_seen=ts, src_ip=ip, user=user, host=host, rule_id=rule,
                    severity="critical", status="new", title="x")
    built = cases.build([al(1, 0, "6.6.6.6", None, "web-01", "CG-001"), al(2, 3, "6.6.6.6", "deploy", "web-01", "CG-002"),
                         al(3, 8, None, "arka", "web-01", "CG-005"), al(4, 9, "7.7.7.7", None, "vpn", "CG-003")])
    assert sorted(len(c["alerts"]) for c in built) == [1, 3]


def test_csv_export_neutralises_formulas():
    from camgoz.api import _cell
    assert _cell('=HYPERLINK("http://x")').startswith("'=")
    assert _cell("elif") == "elif"


def test_analysis_facts_come_from_logs(tmp_path, monkeypatch):
    """Yapay zeka saçmalasa bile sıra, sayı ve sonuç loglardan hesaplanır."""
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(storage, "_mode", "live")
    storage.init_db(mode="live")
    fail = {"TargetUserName": "deneme", "LogonType": 2, "SubStatus": "0xc0000064"}
    evs = [parse_event_xml(_win(4625, **fail, No=i)) for i in range(12)]
    storage.insert_events(evs, "live")
    engine.run("live", ml=False)
    monkeypatch.setattr(analyst.llm, "chat_json", lambda *a: {"ozet": "x", "saldiri_zinciri": ["giriş"], "aksiyonlar": ["y"]})
    r = analyst.explain_alert(1)
    assert r["saldiri_zinciri"] == [f"{evs[0]['ts'][11:19]} deneme hesabıyla 12 başarısız giriş (böyle bir hesap yok)"]
    text = " ".join(r["bilgiler"])
    assert "başarılı giriş: yok" in text and "1 saniye içinde 12 deneme" in text and "bilgisayarın kendisi" in text
    assert "y" not in r["aksiyonlar"]


def test_firewall_block_parsing():
    """Güvenlik duvarının engellediği satır firewall_block olayına dönüşür."""
    line = ("Dec 23 18:05:12 ubuntu-lab kernel: [UFW BLOCK] IN=eth0 OUT= SRC=10.0.2.4 "
            "DST=10.0.2.15 PROTO=TCP SPT=51234 DPT=22 SYN")
    e = parse_events(line)[0]
    assert e["event_type"] == "firewall_block"
    assert e["src_ip"] == "10.0.2.4" and e["user"] is None
    assert e["dst_port"] == "22"                      # port ayrı alan olarak çıkarılmalı
    assert "engelledi" in e["message"] and "SSH" in e["message"]
    # Engellenen bağlantı brute-force alarmı üretmemeli (auth_failure değil)
    assert rules.detect_brute_force([e]) == []


def test_port_scan_detected():
    """Bir IP'den kısa sürede çok sayıda FARKLI port engellenirse port taraması alarmı üretilir."""
    evs = [ev(i, i * 0.03, "firewall_block", ip="10.0.2.4", host="ubuntu-lab", port=str(1000 + i))
           for i in range(12)]
    hits = rules.detect_port_scan(evs)
    assert len(hits) == 1 and "12 farklı port" in hits[0]["description"]


def test_single_port_is_not_scan():
    """Aynı tek porta çok vuruş tarama DEĞİLDİR — yanlış alarm olmamalı."""
    evs = [ev(i, i * 0.02, "firewall_block", ip="10.0.2.9", host="ubuntu-lab", port="22")
           for i in range(20)]
    assert rules.detect_port_scan(evs) == []


def test_recon_then_attack_correlation():
    """Aynı IP önce tarar sonra giriş denerse korelasyon alarmı üretilir."""
    scan = [ev(i, i * 0.02, "firewall_block", ip="10.0.2.4", host="ubuntu-lab", port=str(1000 + i))
            for i in range(12)]
    logins = [ev(100 + i, 1 + i * 0.1, "auth_failure", ip="10.0.2.4", host="ubuntu-lab", user="root")
              for i in range(3)]
    assert len(rules.detect_recon_then_attack(scan + logins)) == 1


def test_scan_without_login_is_not_correlation():
    """Sadece tarama var, giriş denemesi yoksa korelasyon alarmı OLMAMALI."""
    scan = [ev(i, i * 0.02, "firewall_block", ip="10.0.2.4", host="ubuntu-lab", port=str(1000 + i))
            for i in range(12)]
    assert rules.detect_recon_then_attack(scan) == []


def test_lateral_movement_detected():
    """Tek iç kaynak birden çok makineye başarıyla girerse ağda yayılma alarmı üretilir."""
    evs = [ev(i, i * 0.1, "auth_success", ip="10.0.2.15", host=h, user="root")
           for i, h in enumerate(["srv-1", "srv-2", "srv-3"])]
    assert len(rules.detect_lateral_movement(evs)) == 1


def test_single_host_login_is_not_lateral():
    """Tek makineye giriş ağda yayılma DEĞİLDİR — yanlış alarm olmamalı."""
    evs = [ev(i, i * 0.1, "auth_success", ip="10.0.2.15", host="srv-1", user="root")
           for i in range(3)]
    assert rules.detect_lateral_movement(evs) == []
