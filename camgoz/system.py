"""Camgöz'ün çalıştığı bilgisayarın durumu: işlemci, bellek, disk ve log akış hızı.
Değerler psutil ile gerçek zamanlı okunur, son bir saat bellekte tutulur."""

import threading
import time
from collections import deque
from datetime import datetime

import psutil

from . import config, storage

SAMPLE_SEC = 5


class Monitor:
    def __init__(self):
        self.samples: deque = deque(maxlen=3600 // SAMPLE_SEC)
        self._received = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()

    def count(self, n: int) -> None:
        with self._lock:
            self._received += n

    def start(self) -> None:
        self._stop.clear()
        psutil.cpu_percent()   # ilk çağrı ölçüm başlatır, değeri anlamsızdır
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        last = time.monotonic()
        while not self._stop.wait(SAMPLE_SEC):
            now = time.monotonic()
            with self._lock:
                received, self._received = self._received, 0
            self.samples.append({
                "t": datetime.now().astimezone().replace(microsecond=0).isoformat(),
                "cpu": psutil.cpu_percent(), "ram": psutil.virtual_memory().percent,
                "eps": round(received / (now - last), 2)})
            last = now

    def snapshot(self) -> dict:
        disk, ram = psutil.disk_usage(str(config.DATA_DIR)), psutil.virtual_memory()
        size = sum(f.stat().st_size for f in config.DATA_DIR.glob("live.db*"))
        return {"samples": list(self.samples), "cores": psutil.cpu_count(),
                "disk": {"total": disk.total, "used": disk.used, "free": disk.free, "percent": disk.percent},
                "ram": {"total": ram.total, "used": ram.total - ram.available},
                "db_size": size, "live_events": _count_live()}


def _count_live() -> int:
    with storage.session("live") as db:
        return db.execute("SELECT COUNT(*) FROM events").fetchone()[0]


monitor = Monitor()
