<div align="center">

# 🛡️ Camgöz Mini SIEM

**Yapay zeka destekli, tamamen yerel çalışan hafif SIEM**

Linux ve Windows kimlik doğrulama loglarını toplar, MITRE ATT&CK ile eşleştirilmiş korelasyon kuralları ve makine öğrenmesiyle tehditleri tespit eder, her alarmı yerel bir dil modeline analiz ettirir.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Isolation%20Forest-F7931E?logo=scikitlearn&logoColor=white)
![Ollama](https://img.shields.io/badge/LLM-Ollama%20(yerel)-000000)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-C41E3A)
![License](https://img.shields.io/badge/license-All%20Rights%20Reserved-lightgrey)

</div>

![Genel bakış, demo verisiyle](docs/img/overview.png)

---

## Neden?

Küçük ekipler ve öğrenciler için kurumsal SIEM'ler (Splunk, QRadar, Sentinel) ya çok pahalı ya da kurulumu çok ağır. Öte yandan bulut tabanlı yapay zeka araçlarına güvenlik loglarını göndermek, kendi başına bir veri sızıntısı riskidir.

Camgöz bu ikisinin arasındaki boşluğu doldurmak için tasarlandı:

- **Tek komutla çalışır.** Veritabanı sunucusu, Elasticsearch ya da Docker gerekmez.
- **Veri cihazdan çıkmaz.** Yapay zeka analizi [Ollama](https://ollama.com) üzerinden yerel bir modelle yapılır.
- **Analisti yormaz.** Ham alarm yerine saldırı zinciri, olası etki ve önerilen aksiyonlar sunar.

## Özellikler

| Katman | Ne yapar |
|---|---|
| **Canlı toplama** | Linux makinelerden syslog (UDP), Windows Security Event Log (`wevtutil`, Event ID 4624/4625/4720/4728/4732/4756/1102). Aynı log iki kez sayılmaz |
| **Normalizasyon** | Farklı kaynakları ortak bir olay şemasına çevirir (`ts, host, event_type, user, src_ip …`) |
| **Korelasyon** | 10 kural, kayan pencere (sliding window) ve olay kümeleme ile; tekrar eden alarmları birleştirir (deduplication) |
| **UEBA** | Isolation Forest ile her kullanıcının normal davranışını öğrenir, sapmaları **gerekçesiyle** raporlar |
| **AI Analist** | Alarmı, kanıt loglarını ve ilişkili alarmları okuyup saldırı zincirini ve müdahale adımlarını çıkarır |
| **Tehdit avı** | Türkçe soruyu SQL'e çevirir; üretilen sorgu çalıştırılmadan önce güvenlik kontrolünden geçer |
| **Vaka** | Aynı saldırıya ait alarmları IP, hesap, makine ve zamana göre tek vakada birleştirir |
| **Sistem izleme** | Camgöz'ün çalıştığı bilgisayarın işlemci, bellek, disk ve saniyede log (EPS) değerleri |
| **Rapor** | Yazdırılabilir güvenlik raporu, logları ve alarmları CSV olarak indirme |
| **Arayüz** | Siyah-beyaz konsol, koyu ve açık tema, tanıtım turu, vaka inceleme, her log için "bu ne demek?" açıklaması |

## Mimari

```
 ┌──────────────┐  ┌───────────────────┐  ┌──────────────┐
 │ Linux        │  │ Windows Security  │  │ Demo         │
 │ auth.log     │  │ Event Log         │  │ senaryoları  │
 └──────┬───────┘  └─────────┬─────────┘  └──────┬───────┘
        └────────────┬───────┴────────────────────┘
                     ▼
            ┌─────────────────┐
            │ Ayrıştırma ve   │   camgoz/ingest/
            │ normalizasyon   │
            └────────┬────────┘
                     ▼
            ┌─────────────────┐
            │ SQLite (events) │   camgoz/storage.py
            └────────┬────────┘
          ┌──────────┴───────────┐
          ▼                      ▼
 ┌─────────────────┐   ┌──────────────────┐
 │ Korelasyon      │   │ UEBA             │   camgoz/detection/
 │ kuralları (10)  │   │ Isolation Forest │
 └────────┬────────┘   └────────┬─────────┘
          └──────────┬──────────┘
                     ▼
            ┌─────────────────┐       ┌──────────────────┐
            │ Alarmlar        │◄─────►│ AI Analist       │   camgoz/ai/
            │ (dedup, durum)  │       │ Ollama · yerel   │
            └────────┬────────┘       └──────────────────┘
                     ▼
            ┌─────────────────┐
            │ FastAPI + Web   │   camgoz/api.py, web/
            │ SOC konsolu     │
            └─────────────────┘
```

## Tespit kapsamı

| ID | Tespit | Taktik | Teknik |
|---|---|---|---|
| CG-001 | Kaba kuvvet (brute-force) | Credential Access | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| CG-002 | Kaba kuvvet sonrası başarılı giriş | Initial Access | [T1078](https://attack.mitre.org/techniques/T1078/) |
| CG-003 | Parola püskürtme (password spraying) | Credential Access | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| CG-004 | Mesai dışı oturum açma | Initial Access | [T1078](https://attack.mitre.org/techniques/T1078/) |
| CG-005 | Yeni hesabın yetkili gruba eklenmesi | Persistence | [T1098](https://attack.mitre.org/techniques/T1098/) |
| CG-006 | Güvenlik günlüğünün temizlenmesi | Defense Evasion | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) |
| CG-007 | Dış ağ oturumunda root yetkisi alınması | Privilege Escalation | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |
| CG-008 | Port taraması (çok sayıda engellenen bağlantı) | Reconnaissance | [T1595](https://attack.mitre.org/techniques/T1595/) |
| CG-009 | Keşiften saldırıya geçiş (korelasyon) | Initial Access | [T1133](https://attack.mitre.org/techniques/T1133/) |
| CG-010 | Ağda yayılma (tek kaynaktan çok makineye başarılı giriş) | Lateral Movement | [T1021.004](https://attack.mitre.org/techniques/T1021/004/) |
| CG-ML1 | Olağandışı kullanıcı davranışı (UEBA) | Anomaly | [T1021](https://attack.mitre.org/techniques/T1021/) |

Kuralların [Sigma](https://github.com/SigmaHQ/sigma) formatındaki karşılıkları `rules/sigma/` klasöründedir; başka SIEM'lere taşınabilir.

### UEBA nasıl çalışır?

Kurallar bilinen saldırıları yakalar, UEBA ise **bilinmeyenleri**:

1. Her kullanıcının her saati bir özellik vektörüne çevrilir: başarılı/başarısız giriş, farklı sunucu ve IP sayısı, ilk kez görülen IP, günün saati (sin/cos kodlamalı), mesai dışı bayrağı.
2. **Isolation Forest** tüm saatlerle etiketsiz olarak eğitilir; diğerlerinden kolay ayrışan saatler anormal sayılır.
3. Modelin "kara kutu" kalmaması için her anomali, kullanıcının **kendi geçmişiyle** karşılaştırılarak açıklanır:
   > *"saat 03:00'te aktif (bu kullanıcı normalde gece çalışmıyor); daha önce hiç görülmemiş IP: 10.0.30.77; 4 farklı sunucu (normalde ~1.1)"*
4. Hesaba **dışarıdan** yapılan saldırı denemeleri kullanıcının davranışı sayılmaz (onları kurallar yakalar). Bu, yanlış pozitifleri ciddi ölçüde azaltır.

## Yapay zeka katmanında güvenlik tasarımı

Bir güvenlik aracının yapay zekası da saldırı yüzeyidir. Bu yüzden:

- **Yerel model:** Loglar hiçbir harici API'ye gönderilmez. Ollama varsayılan olarak yalnızca `127.0.0.1` üzerinden dinler.
- **LLM çıktısına güvenilmez:** Tehdit avında üretilen SQL; sadece `SELECT` olmalı, tek ifade içermeli, yorum ve yasaklı komut barındırmamalı. Ardından **salt okunur** bir bağlantı ve işlem süresi sınırıyla çalıştırılır.
- **Log içeriği saldırgan kontrolündedir:** Kullanıcı adı alanına yazılan `<script>` gibi içerikler arayüzde her zaman kaçışlanarak (escape) gösterilir.
- **Zarif bozulma:** Model çevrimdışıysa sistem çökmez; analiz, kurala özel müdahale kılavuzlarına (playbook) geri döner.

## Hızlı başlangıç

**Gereksinimler:** Python 3.11+ ve isteğe bağlı olarak [Ollama](https://ollama.com) (`ollama pull qwen2.5:7b`)

```bash
pip install -r requirements.txt
python run.py serve     # http://127.0.0.1:8800
```

Windows'ta `baslat.bat` aynı işi yapar. Bu bilgisayarın güvenlik günlüğünün de okunması için dosyayı yönetici olarak çalıştırın.

Camgöz boş açılır. Uydurma demo verisi ayrı bir veritabanındadır ve sol alttaki **Demo** düğmesiyle açılır.

### Linux makine bağlama

Linux makineler loglarını rsyslog ile UDP 5514 portuna gönderir. VirtualBox NAT ağındaki bir Ubuntu için:

```bash
echo 'auth,authpriv.* @10.0.2.2:5514' | sudo tee /etc/rsyslog.d/90-camgoz.conf
sudo systemctl restart rsyslog
```

Diğer ağ türleri uygulamadaki **Kaynaklar** sayfasında anlatılır. Eski bir log dosyası `python run.py ingest-linux auth.log` ile eklenir.

## Demo senaryosu

Demo, 12 kullanıcılı küçük bir şirketin son 7 gününü üretir (normal mesai trafiği, servis hesapları, internetten sürekli gelen bot gürültüsü). Buna ek olarak **dün gece** şu olaylar yaşanır:

| Saat | Olay | Yakalayan |
|---|---|---|
| 02:07 | `185.220.101.47`, `web-01`'e 4 dakikada 52 SSH denemesi yapar | CG-001 |
| 02:10 | `deploy` hesabıyla giriş başarılı olur | CG-002, CG-004, UEBA |
| 02:13 | Saldırgan `sudo /bin/bash` ile root olur | CG-007 |
| 02:15 | `sysupdate` adlı arka kapı hesabı açılıp `sudo` grubuna eklenir | CG-005 |
| 02:41 | `45.155.205.12`, VPN'e 16 hesapla password spray yapar | CG-003 |
| 03:24 | `ahmet.k` hesabı tanınmayan bir IP'den gece 4 sunucuya bağlanır | UEBA, CG-004 |
| 03:52 | Domain Controller'da `svc_backup` açılıp **Domain Admins**'e eklenir | CG-005 |
| 04:05 | Saldırgan güvenlik günlüğünü temizler | CG-006 |

**Test sonucu:** Demo, 5 farklı rastgele veri seti ve 36 farklı çalıştırma zamanıyla toplam 180 kez üretildi. Saldırı adımlarının tamamı her seferinde yakalandı; 180 çalıştırmanın 9'unda birer yanlış pozitif oluştu. Dokuzunda da neden aynıydı: CG-003 kuralı, kısa sürede birkaç farklı hesap deneyen sıradan bir internet botunu password spraying olarak işaretledi. Bu sonuçlar sentetik veriye aittir, gerçek ortamdaki başarıyı göstermez.

| Alarm triyajı ve AI analizi | Doğal dilde tehdit avı |
|---|---|
| ![Alarmlar](docs/img/alerts.png) | ![Tehdit avı](docs/img/hunt.png) |

## Proje yapısı

```
camgoz-siem/
├── run.py                    # Komut satırı (serve, ingest-linux, detect, demo, reset)
├── baslat.bat                # Windows için tek tık başlatıcı
├── camgoz/
│   ├── config.py             # Ayarlar (ortam değişkenleriyle değiştirilebilir)
│   ├── storage.py            # SQLite şeması ve veri erişimi
│   ├── api.py                # FastAPI REST API (/docs adresinde dokümantasyon)
│   ├── ingest/               # live (canlı akış), linux_auth, windows_security, demo
│   ├── detection/            # rules (korelasyon), ueba (ML), engine (hat)
│   ├── cases.py              # Alarmları vakalara toplar
│   ├── explain.py            # Logların sade Türkçe açıklamaları
│   └── ai/                   # llm (Ollama istemcisi), analyst (analiz + tehdit avı)
├── web/                      # SOC konsolu (framework'süz HTML/CSS/JS)
├── rules/sigma/              # Kuralların Sigma karşılıkları
├── tests/                    # pytest birim testleri
└── docs/                     # Ekran görüntüleri ve öğrenme rehberi
```

## Testler

```bash
python -m pytest -q
```

Ayrıştırıcılar, her korelasyon kuralı (eşik üstü / altı durumlar) ve SQL güvenlik kontrolü test edilmektedir.

## Sınırlamalar

Camgöz bir öğrenme ve portfolyo projesidir; üretim ortamı için tasarlanmamıştır.

- Tek düğüm ve SQLite: günde yüz binlerce olay ölçeğine uygundur, milyonlara değil.
- Syslog UDP ile gelir: şifresizdir ve gönderen doğrulanmaz. Yalnızca özel ağ adresleri kabul edilir, laboratuvar ağı dışında kullanılmamalıdır.
- UEBA modeli kullanıcıların normalini öğrenmek için birkaç günlük veriye ihtiyaç duyar.
- API'de kimlik doğrulama yoktur; bu yüzden varsayılan olarak yalnızca `127.0.0.1` üzerinden dinler.

## Geliştirme planı

Camgöz, yazarı tarafından aktif olarak geliştirilmektedir. Planlanan sonraki aşamalar: TLS ile şifreli syslog taşıması, Sigma kurallarını doğrudan çalıştıran bir tespit motoru, tehdit istihbaratı zenginleştirme (AbuseIPDB, GeoIP), Telegram ve e-posta alarm bildirimleri, ve otomatik müdahale (SOAR) ile şüpheli adreslerin güvenlik duvarında engellenmesi.

## Lisans ve kullanım

© 2026 **Muhammed Sakzeki** — Tüm hakları saklıdır.

Bu depo bir portfolyo ve gösterim çalışmasıdır; kaynak kod yalnızca incelenmek üzere herkese açık olarak paylaşılmıştır. Yazarın önceden yazılı izni olmadan kodun tamamının ya da bir bölümünün kopyalanması, kullanılması, değiştirilmesi, dağıtılması veya türev çalışma üretilmesi serbest değildir. İzin veya iş birliği için yazarla iletişime geçebilirsiniz. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.
