"""
Canlı log akışı. Arka planda iki toplayıcı çalışır:

  SyslogReceiver  : Sanal makinelerin (Ubuntu, Kali ...) rsyslog ile gönderdiği satırları alır
  WindowsWatcher  : Bu bilgisayarın güvenlik günlüğünü birkaç saniyede bir yoklar

İkisi de gerçek veritabanına (live.db) yazar ve yeni olay gelince tespitleri çalıştırır.
"""

import platform
import re
import socket
import threading
import time
from datetime import datetime

from .. import config, storage
from ..detection import engine
from ..system import monitor
from . import linux_auth, windows_security

PRI = re.compile(r"^<\d{1,3}>")
ML_INTERVAL = 600   # makine öğrenmesi modeli en fazla 10 dakikada bir yeniden eğitilir


def now() -> str:
    return datetime.now().astimezone().replace(microsecond=0).isoformat()


def parse_syslog(data: bytes) -> tuple[str | None, list[dict]]:
    """Ağdan gelen bir syslog paketini (gönderen makine adı, olaylar) haline getirir."""
    line = PRI.sub("", data.decode("utf-8", "replace").strip("\x00\r\n "))
    head = linux_auth.ISO.match(line) or linux_auth.SYSLOG.match(line)
    if not head:
        return None, []
    events = linux_auth.parse_events(line)
    if head.re is linux_auth.SYSLOG:
        # Klasik formatta saat dilimi yazmaz. Sanal makinenin saati farklı bir dilimdeyse
        # olay saatler kaymış görünür, bu yüzden paketin bize ulaştığı anı kullanırız.
        for e in events:
            e["ts"] = now()
    return head["host"], events


class Collector:
    def __init__(self):
        self.hosts: dict[str, dict] = {}
        self.syslog = {"state": "off", "detail": ""}
        self.windows = {"state": "off", "detail": "", "last": None}
        self._dirty = threading.Event()
        self._stop = threading.Event()
        self._sock = None

    def start(self) -> None:
        storage.init_db(mode="live")
        for target in (self._syslog_loop, self._windows_loop, self._detect_loop):
            threading.Thread(target=target, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self._dirty.set()
        if self._sock:
            self._sock.close()

    def _store(self, events: list[dict]) -> None:
        new = storage.insert_events(events, mode="live") if events else 0
        if new:
            monitor.count(new)
            self._dirty.set()

    # ---------------- syslog (UDP) ----------------
    def _syslog_loop(self) -> None:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.bind((config.SYSLOG_HOST, config.SYSLOG_PORT))
            self._sock.settimeout(1)
        except OSError as exc:
            self.syslog = {"state": "error", "detail": f"{config.SYSLOG_PORT} portu açılamadı: {exc}"}
            return
        self.syslog = {"state": "on", "detail": ""}
        while not self._stop.is_set():
            try:
                data, (ip, _) = self._sock.recvfrom(8192)
            except TimeoutError:
                continue
            except OSError:
                if self._stop.is_set():
                    return
                continue   # Windows, kapalı porttan dönen ICMP yanıtını hata olarak bildirir
            if config.is_internal(ip):
                try:
                    self.receive(data, ip)
                except Exception as exc:      # bozuk tek bir satır alıcıyı durdurmasın
                    self.syslog["detail"] = f"Bir satır işlenemedi: {exc}"

    def receive(self, data: bytes, ip: str) -> None:
        host, events = parse_syslog(data)
        if not host:
            return
        if host in self.hosts or len(self.hosts) < 200:
            seen = self.hosts.setdefault(host, {"lines": 0})
            seen.update(ip=ip, last=now(), lines=seen["lines"] + 1)
        self._store(events)

    # ---------------- Windows ----------------
    def _windows_loop(self) -> None:
        if platform.system() != "Windows":
            self.windows["state"] = "unsupported"
            return
        last_record = 0
        while not self._stop.is_set():
            try:
                events = windows_security.collect(500, after_record=last_record)
                self.windows["state"], self.windows["detail"] = "on", ""
                if events:
                    last_record = max(last_record, *(e["record_id"] for e in events))
                    self.windows["last"] = max(e["ts"] for e in events)
                    self._store(events)
            except PermissionError as exc:
                self.windows.update(state="denied", detail=str(exc))
            except Exception as exc:
                self.windows.update(state="error", detail=str(exc))
            self._stop.wait(config.WINDOWS_POLL_SEC if self.windows["state"] == "on" else 20)

    # ---------------- tespit ----------------
    def _detect_loop(self) -> None:
        last_ml = 0.0
        while True:
            self._dirty.wait()
            if self._stop.is_set():
                return
            self._dirty.clear()
            ml = time.monotonic() - last_ml > ML_INTERVAL
            try:
                engine.run("live", ml=ml)
                if ml:
                    last_ml = time.monotonic()
            except Exception as exc:
                self.syslog["detail"] = f"Tespit çalışmadı: {exc}"
            self._stop.wait(2)   # patlama anında her satır için değil, 2 saniyede bir çalış


collector = Collector()
