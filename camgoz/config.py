"""
Merkezi ayarlar.
Her değer bir ortam değişkeniyle (environment variable) değiştirilebilir,
böylece kodu değiştirmeden farklı ortamlarda çalıştırılabilir.
"""

import ipaddress
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("CAMGOZ_DATA_DIR", BASE_DIR / "data"))
WEB_DIR = BASE_DIR / "web"

# --- Yapay zeka (Ollama) ---
OLLAMA_URL = os.getenv("CAMGOZ_OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.getenv("CAMGOZ_MODEL", "qwen2.5:7b")
OLLAMA_TIMEOUT = int(os.getenv("CAMGOZ_OLLAMA_TIMEOUT", "120"))

# --- Web sunucusu ---
# Varsayılan olarak sadece bu bilgisayardan erişilir (127.0.0.1).
HOST = os.getenv("CAMGOZ_HOST", "127.0.0.1")
PORT = int(os.getenv("CAMGOZ_PORT", "8800"))

# --- Syslog alıcısı (sanal makineler loglarını buraya gönderir) ---
# Web arayüzünden ayrı bir kapıdır: sadece log satırı kabul eder, hiçbir şey döndürmez
# ve yalnızca özel ağ adreslerinden (192.168.x.x, 10.x.x.x ...) gelen paketleri dinler.
SYSLOG_HOST = os.getenv("CAMGOZ_SYSLOG_HOST", "0.0.0.0")
SYSLOG_PORT = int(os.getenv("CAMGOZ_SYSLOG_PORT", "5514"))
WINDOWS_POLL_SEC = int(os.getenv("CAMGOZ_WINDOWS_POLL", "4"))

# --- Tespit eşikleri ---
BRUTE_FORCE_THRESHOLD = int(os.getenv("CAMGOZ_BF_THRESHOLD", "10"))   # deneme sayısı
BRUTE_FORCE_WINDOW_MIN = int(os.getenv("CAMGOZ_BF_WINDOW", "5"))       # dakika
SPRAY_USER_THRESHOLD = int(os.getenv("CAMGOZ_SPRAY_USERS", "6"))       # farklı kullanıcı
SPRAY_WINDOW_MIN = int(os.getenv("CAMGOZ_SPRAY_WINDOW", "15"))
OFF_HOURS = (0, 6)                                                       # 00:00 - 05:59
PORT_SCAN_THRESHOLD = int(os.getenv("CAMGOZ_SCAN_PORTS", "8"))           # farklı port sayısı (UFW log hız sınırı nedeniyle taramanın tamamı gelmeyebilir)
PORT_SCAN_WINDOW_MIN = int(os.getenv("CAMGOZ_SCAN_WINDOW", "2"))         # dakika
CORRELATE_WINDOW_MIN = int(os.getenv("CAMGOZ_CORR_WINDOW", "10"))        # tarama → giriş arası kaç dk
LATERAL_HOST_THRESHOLD = int(os.getenv("CAMGOZ_LATERAL_HOSTS", "2"))     # kaç farklı makineye giriş
LATERAL_WINDOW_MIN = int(os.getenv("CAMGOZ_LATERAL_WINDOW", "10"))       # dakika

# --- UEBA (davranış analizi) ---
UEBA_CONTAMINATION = float(os.getenv("CAMGOZ_UEBA_CONTAMINATION", "0.01"))
UEBA_REPORT_HOURS = int(os.getenv("CAMGOZ_UEBA_REPORT_HOURS", "48"))


def is_internal(ip: str | None) -> bool:
    """IP özel (iç) ağ adresi mi? Geçersiz ya da boş değerler için False döner."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False
