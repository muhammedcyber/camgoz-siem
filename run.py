"""
Camgöz komut satırı.

Kullanım:
  python run.py serve                 Camgöz'ü başlat (http://127.0.0.1:8800)
  python run.py ingest-linux auth.log Eski bir auth.log dosyasını içe aktar
  python run.py detect                Tespitleri yeniden çalıştır
  python run.py demo                  Demo verisini baştan oluştur
  python run.py reset                 Gerçek veriyi sil ve sıfırdan başla
"""

import argparse
import sys
import webbrowser

from camgoz import __version__, config, storage

BANNER = r"""
  \===/  Camgöz SIEM v{v}
   \=/   Yapay zeka destekli hafif SIEM
"""


def _detect():
    from camgoz.detection import engine
    r = engine.run()
    print(f"  {r['events']} olay analiz edildi → {r['alerts']} alarm ({r['new_alerts']} yeni)")
    for rule_id, n in r["per_rule"].items():
        if n:
            print(f"      {rule_id}: {n}")


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")   # Windows konsolunda Türkçe karakterler için
    p = argparse.ArgumentParser(description="Camgöz SIEM")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo")
    s = sub.add_parser("serve")
    s.add_argument("--no-browser", action="store_true")
    li = sub.add_parser("ingest-linux")
    li.add_argument("path")
    sub.add_parser("detect")
    sub.add_parser("reset")
    args = p.parse_args()

    print(BANNER.format(v=__version__))
    for mode in storage.MODES:
        storage.init_db(mode=mode)

    if args.cmd == "demo":
        from camgoz.api import load_demo
        r = load_demo()
        print(f"  Demo hazır: {r['events']} olay, {r['alerts']} alarm. Arayüzde 'Demo' düğmesiyle açılır.")

    elif args.cmd == "ingest-linux":
        from camgoz.ingest import linux_auth
        n = storage.insert_events(linux_auth.parse_file(args.path))
        print(f"  {n} yeni olay eklendi: {args.path}")
        _detect()

    elif args.cmd == "detect":
        _detect()

    elif args.cmd == "reset":
        if input("  Gerçek veri kalıcı olarak silinecek. Emin misin? (evet/hayır) ").strip().lower() == "evet":
            storage.init_db(reset=True, mode="live")
            print("  Gerçek veri silindi.")

    elif args.cmd == "serve":
        import socket

        import uvicorn
        url = f"http://{config.HOST}:{config.PORT}"
        with socket.socket() as probe:
            if probe.connect_ex((config.HOST, config.PORT)) == 0:
                sys.exit(f"  {config.PORT} portu dolu. Açık kalan eski Camgöz ya da Nöbetçi penceresini kapatıp tekrar dene.")
        print(f"  Arayüz: {url}\n  Durdurmak için bu pencerede Ctrl+C'ye bas ya da pencereyi kapat.\n")
        if not args.no_browser:
            import threading
            threading.Timer(1.5, webbrowser.open, [url]).start()
        uvicorn.run("camgoz.api:app", host=config.HOST, port=config.PORT, log_level="warning")


if __name__ == "__main__":
    main()
