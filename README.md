# Sentinel AI Network IDS v2.0

### Yapay zekâ destekli ağ anomalisi tespiti, açıklanabilir alarm triyajı ve ECS uyumlu SIEM çıktısı

Sentinel; TCP/UDP paket yükünü okumadan L3/L4 başlık ve hız özelliklerini skorlayan, MITRE ATT&CK bağlamı ekleyen, yanlış pozitifleri durum bilgili kurallarla triyaj eden ve sonuçları PostgreSQL, ECS JSONL ve PyQt5 SOC paneline taşıyan savunma odaklı bir laboratuvar IDS'idir. Trafiği engellemez; gözlemler, açıklar ve kaydeder.

**Türkçe** | [English](README.en.md)

[![CI](https://github.com/Emirhanblc/sentinel-ai-network-ids/actions/workflows/ci.yml/badge.svg)](https://github.com/Emirhanblc/sentinel-ai-network-ids/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.6-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)](https://scikit-learn.org/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white)](https://docs.docker.com/compose/)
[![PyQt5](https://img.shields.io/badge/PyQt5-5.15-41CD52?style=flat-square&logo=qt&logoColor=white)](https://www.riverbankcomputing.com/software/pyqt/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Enriched-E34F26?style=flat-square)](https://attack.mitre.org/)

![Sentinel AI Network IDS Dashboard](assets/dashboard.png)

## Neden Sentinel?

Scapy, IPv4 TCP/UDP başlıklarından `dst_port`, `packet_size`, `send_rate`, `syn` ve `ack` özelliklerini çıkarır; paket yükü açılmaz ve şifreli içerik çözülmez. FastAPI servisi bu vektörü CICIDS2017 ile eğitilmiş dört sınıflı Random Forest modeline (`Temiz`, `DDoS`, `Brute Force`, `Port Scan`) gönderir. v2.0 triyaj katmanı model olasılığını, dar kapsamlı yerel keşif filtresini ve kaynak/sınıf bazlı kayan pencere davranışını birleştirir. Her karar, sessizce düşürülmek yerine gerekçesiyle denetlenebilir durumda kalır.

## v2.0 Mimarisi

```mermaid
flowchart LR
    LIVE["Canlı Host Sniffer<br/>Scapy / Npcap"] -->|"POST /predict"| API
    DEMO["Docker Trafik Simülatörü<br/>--profile demo"] -->|"POST /predict"| API

    subgraph INFERENCE["Çıkarım"]
        API["FastAPI Inference Service"]
        RF["Scikit-Learn Random Forest<br/>predict + predict_proba"]
        API <--> RF
    end

    API --> TRIAGE
    subgraph TRIAGE_LAYER["Detection & Triage Layer"]
        TRIAGE["MITRE ATT&CK Enrichment<br/>Confidence Threshold<br/>Stateful Sliding-Window FP Mitigation"]
    end

    TRIAGE --> DB[("PostgreSQL<br/>Kalıcı telemetri ve alarmlar")]
    TRIAGE --> ECS["ECS JSONL SIEM Log<br/>logs/siem_alerts.jsonl"]
    TRIAGE -.->|"opsiyonel"| WEBHOOK["SIEM Webhook"]
    DB --> EXPORT["GET /siem/export"]
    API --> DASH["PyQt5<br/>Canlı İzleme Paneli"]
    DB --> API
```

Canlı dinleyici ve PyQt5 paneli ana makinede, API ve PostgreSQL Docker Compose içinde çalışabilir. Demo profili gerçek paket yakalamadan deterministik normal ve saldırı senaryolarını aynı `POST /predict` hattından geçirir. Eğitilmiş `models/model.pkl` bulunamazsa API demo için deterministik fallback sınıflandırıcıyı kullanır ve `/health` yanıtında `model=fallback` bildirir; geçerli bir model her zaman önceliklidir.

## Hızlı Başlangıç

### Seçenek A — Tek komutlu Docker Demo

Linux, macOS ve Windows'ta çalışır; Npcap veya yönetici paket-yakalama yetkisi gerekmez.

```bash
git clone https://github.com/Emirhanblc/sentinel-ai-network-ids.git
cd sentinel-ai-network-ids
cp .env.example .env
docker compose --profile demo up --build
```

Windows PowerShell'de ortam dosyası komutu:

```powershell
Copy-Item .env.example .env
docker compose --profile demo up --build
```

Başlatmadan önce `.env` içindeki `POSTGRES_DB`, `POSTGRES_USER` ve `POSTGRES_PASSWORD` yer tutucularını yerel değerlerle değiştirin. Gerçek sırları `.env.example` içine yazmayın.

Çalışan sistemi doğrulayın:

- Sağlık: <http://127.0.0.1:8000/health>
- OpenAPI: <http://127.0.0.1:8000/docs>
- Eğitim metrikleri: <http://127.0.0.1:8000/metrics>
- Canlı SIEM dışa aktarımı: <http://127.0.0.1:8000/siem/export>

JSONL akışını başka bir terminalde izleyin:

```bash
tail -f logs/siem_alerts.jsonl
```

```powershell
Get-Content .\logs\siem_alerts.jsonl -Wait
```

### Seçenek B — Canlı Host Yakalama + PyQt5 Panel

Windows canlı yakalama için [Npcap](https://npcap.com/#download) kurun, **Install Npcap in WinPcap API-compatible Mode** seçeneğini etkinleştirin ve dinleyici terminalini yönetici olarak açın.

```powershell
git clone https://github.com/Emirhanblc/sentinel-ai-network-ids.git
cd sentinel-ai-network-ids
Copy-Item .env.example .env
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
docker compose up --build db api
```

İkinci bir yönetici PowerShell terminalinde ağ arayüzünü bulun ve dinleyiciyi başlatın:

```powershell
.\venv\Scripts\Activate.ps1
python -c "from scapy.all import get_if_list; print(get_if_list())"
python -m src.sniffer --iface "ARAYUZ_ADI" --output http
```

Üçüncü terminalde canlı paneli açın:

```powershell
.\venv\Scripts\Activate.ps1
python -m ui.main
```

Linux/macOS canlı yakalamada Npcap yerine libpcap ve uygun capture yetkileri gerekir; sanal ortam etkinleştirme komutu `source venv/bin/activate` şeklindedir.

İsteğe bağlı model eğitimi:

```powershell
python -m data.download_dataset
python -m data.train
```

## Detection Engineering ve SIEM Entegrasyonu

### MITRE ATT&CK eşlemesi

| Model sınıfı | Teknik | Teknik adı | Taktik | Temel önem |
| --- | --- | --- | --- | --- |
| `DDoS` | `T1498` | Network Denial of Service | Impact | `critical` |
| `Port Scan` | `T1046` | Network Service Discovery | Discovery | `medium` |
| `Brute Force` | `T1110` | Brute Force | Credential Access | `high` |
| `Temiz` | — | — | — | `info` |

### Alarm triyaj durumları

| Durum | Anlamı |
| --- | --- |
| `confirmed` | Model ve gerekli davranışsal teyit saldırı alarmını doğruladı. |
| `needs_review` | Güven skoru eşik altında veya DDoS/port taraması için kayan pencere kanıtı henüz yetersiz. |
| `suppressed_fp` | mDNS/SSDP gibi dar tanımlı yerel keşif trafiği yanlış pozitif adayı olarak işaretlendi; olay açık `triage_reason` ile kaydedilir. Uygulama `benign_filtered` yerine bu adı üretir. |
| `benign` | Model olayı `Temiz` sınıfına verdi; trafik PostgreSQL'e yazılır, tehdit alarmı/SIEM olayı oluşturulmaz. |

Başlıca ortam değişkenleri:

| Değişken | Varsayılan | İşlev |
| --- | ---: | --- |
| `ALERT_CONFIDENCE_THRESHOLD` | `0.80` | Tehdit sınıfı için model güven eşiği. |
| `FP_LOCAL_DISCOVERY_FILTER_ENABLED` | `true` | mDNS/SSDP ve tanımlı yerel broadcast filtresi. |
| `FP_WINDOW_SECONDS` | `10` | Kaynak ve sınıf bazlı kayan pencere süresi. |
| `DDOS_MIN_HITS_IN_WINDOW` | `3` | DDoS doğrulaması için minimum pencere isabeti. |
| `PORTSCAN_MIN_DISTINCT_PORTS` | `3` | Port taraması doğrulaması için minimum farklı hedef port. |
| `SIEM_LOG_PATH` | `logs/siem_alerts.jsonl` | ECS uyumlu JSONL hedefi. |
| `SIEM_WEBHOOK_URL` | boş | Ayarlanırsa alarmı çıkarım yolunu bloklamadan HTTP POST ile iletir. |

### ECS uyumlu alarm örneği

Aşağıdaki alan yapısı `src/siem/ecs.py` tarafından yazılan şemayla aynıdır; adresler dokümantasyon için özel ağ aralıklarındadır.

```json
{
  "@timestamp": "2026-12-01T09:00:00Z",
  "event": {
    "kind": "alert",
    "category": ["network", "intrusion_detection"],
    "action": "DDoS",
    "severity": "critical",
    "outcome": "confirmed"
  },
  "source": {"ip": "10.0.0.8", "port": 54321},
  "destination": {"ip": "10.0.0.10", "port": 443},
  "network": {"transport": "tcp", "bytes": 1500},
  "threat": {
    "framework": "MITRE ATT&CK",
    "tactic": {"name": "Impact"},
    "technique": {"id": "T1498", "name": "Network Denial of Service"}
  },
  "sentinel": {
    "confidence": 0.9423,
    "threshold": 0.8,
    "model_version": "v2.0",
    "triage_reason": "confirmed_ml_and_behavior"
  }
}
```

## Model Performansı ve Gerçek Trafik Benchmark'ı

### Offline eğitim raporu

Doğrulanmış `models/metrics.json`, CICIDS2017'den sınıf başına en fazla 100.000 kayıtla oluşturulan 315.342 satırlık dört sınıflı veri kümesini raporlar. Ayrılmış test kümesi 63.069 satırdır; sonuçlar 2026-10-26 tarihinde, `seed=42` ile üretilmiştir.

| Ortalama | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| Macro | 0.9821 | 0.9880 | 0.9850 |
| Weighted | 0.9890 | 0.9889 | 0.9889 |

Offline doğruluk `0.9889` değeridir. Sınıf F1 skorları: `Temiz 0.9832`, `DDoS 0.9936`, `Brute Force 0.9705`, `Port Scan 0.9928`.

![CICIDS2017 karışıklık matrisi](docs/figures/confusion-matrix.svg)

Bu değerler canlı paket başarımı değildir. Eğitim tamamlanmış CICIDS2017 akış özetlerini, dinleyici ise paket başlığını ve kaynak başına bir saniyelik hız penceresini kullanır. Ayrıntı için [model kartına](docs/model_card.md) bakın.

### Before vs. After yanlış pozitif benchmark'ı

[`docs/reports/fp_analysis_report.md`](docs/reports/fp_analysis_report.md) içindeki yeniden üretilebilir rapor (`python scripts/benchmark_fp.py --evaluate`, veri kümesi: `data/samples/sample_benign_baseline.jsonl`) şu doğrulanmış sonucu içerir:

| Metrik | Raw ML | Sentinel AI v2.0 Triage |
| --- | ---: | ---: |
| Benign olay | 165 | 165 |
| Doğrulanmış yanlış pozitif | 36 | 0 |
| FPR | 21.82% | 0.00% |
| FPR azalması | — | 100.00% |

| Saldırı senaryosu | Raw ML recall | Sentinel AI v2.0 Triage recall |
| --- | ---: | ---: |
| DDoS | 100.00% | 100.00% |
| Port Scan | 100.00% | 100.00% |
| Brute Force | 100.00% | 100.00% |

Ham modelin 36 yanlış pozitifinin tamamı triyajda elendi (`transient_spike_uncorroborated`: 19, `low_confidence_below_threshold`: 17). Sonuç izlenebilir bir baseline ölçümüdür; genellenebilir üretim FPR iddiası değildir ve yerel etiketli yakalamalarla (`--dataset`) tekrar ölçülmelidir.

## Mühendislik Vaka Çalışması: False Positive Root Cause Analysis

1. **Observation (Symptom)** — Canlı trafik kök neden çalışmasında izole outbound HTTP/80 CDN burst'ü ile mDNS (`UDP/5353`) ve SSDP (`UDP/1900`) yerel multicast keşfi, DDoS/anomali adayları için riskli örüntüler olarak belirlendi. Bu örnekler `data/samples/sample_benign_baseline.jsonl` ve `tests/detection/test_fp_regression.py` içinde yeniden üretilebilir. Baseline üzerinde ham model 36/165 FP üretir; v2.0 triyaj doğrulanmış FP'yi 0/165'e indirir.
2. **Root Cause** — CICIDS2017 laboratuvar akış özetleri ile modern host trafiğinin dağılımı ve özellik semantiği aynı değildir. Ayrıca tek paketteki yüksek `send_rate`, zamansal teyit olmadan kısa CDN burst'ünü saldırı gibi gösterebilir.
3. **Engineering Fix** — mDNS/SSDP için dar kapsamlı filtre olayları sessizce silmez; `suppressed_fp` ve açık `benign_local_multicast_noise` gerekçesi üretir. Güven eşiği düşük skoru `needs_review` durumuna indirger. DDoS için isabet sayısı, port taraması için farklı hedef port sayısı kayan pencerede teyit edilir.
4. **Verification & Regression Lock** — Güncel raporda 165 benign olayda Raw ML `36/165` FP (`21.82% FPR`), v2.0 triyaj `0/165` doğrulanmış FP (`0.00% FPR`, `%100.00` azalma) ve DDoS/Port Scan/Brute Force senaryolarının her birinde `%100.00` recall vardır. İzole HTTP burst'ü, mDNS/SSDP bastırma gerekçeleri, gerçek saldırı teyidi ve tracker reset davranışı [`tests/detection/test_fp_regression.py`](tests/detection/test_fp_regression.py) ile kilitlenmiş ve [GitHub Actions CI](.github/workflows/ci.yml) içinde çalıştırılmıştır.

## Bilinen Sınırlamalar ve Mühendislik Trade-off'ları

- **Şifreli trafik görünürlüğü:** Sistem yalnızca L3/L4 başlıklarını ve akış-hız metadatasını inceler; TLS deep packet inspection (DPI) yapmaz. İçerik tabanlı kötü amaçlı davranışlar görünmeyebilir.
- **Dataset drift:** CICIDS2017 laboratuvar trafiği güncel kurumsal/ev ağı örüntülerinden farklıdır. Yerel baseline üzerinde sürekli eşik kalibrasyonu veya aynı özellik çıkarıcıyla toplanmış etiketli veriyle yeniden eğitim gerekir.
- **Throughput ceiling:** Python + Scapy user-space yakalama host/laboratuvar ölçeği içindir; multi-gigabit kurumsal backbone TAP için uygun değildir. Bu ölçekte eBPF/XDP, Zeek veya Suricata sensörü tercih edilir.
- **In-memory durum:** Kayan pencere tek API instance belleğinde yaşar. Yatay ölçeklemede kaynak/sınıf durumunu Redis gibi ortak bir depoya taşımadan instance'lar tutarlı teyit üretemez.
- **Kontrol düzlemi:** API'de kimlik doğrulama, TLS ve hız sınırlama yoktur. Yalnızca `127.0.0.1` veya yetkili laboratuvar ağında kullanılmalıdır; açık `/predict` sahte özellik gönderimine açıktır.
- **IDS, IPS değil:** Sentinel paket düşürmez, bağlantı kesmez ve otomatik engelleme uygulamaz. İnsan incelemesini destekleyen alarm ve telemetri üretir.

## Yerel Kalite Kontrolü

Geliştirme bağımlılıklarını kurduktan sonra CI ile aynı kontrolleri çalıştırın:

```powershell
python -m pip install -r requirements-dev.txt
ruff check .
pytest -v
```

Mevcut suite **40 test** toplar. [`.github/workflows/ci.yml`](.github/workflows/ci.yml) Ruff, `pytest -v`, false-positive benchmark ve Docker demo smoke testini çalıştırır.

## Proje Yapısı

```text
sentinel-ai-network-ids/
├── .github/workflows/     # CI: lint, test, benchmark ve Docker smoke
├── assets/                # Dashboard ve SOC ekran görüntüleri
├── data/
│   ├── samples/           # Anonim benign benchmark kayıtları
│   ├── download_dataset.py
│   ├── train.py
│   └── export_figures.py
├── docs/
│   ├── figures/           # Karışıklık matrisi
│   ├── reports/           # FP benchmark raporu
│   ├── outreach/          # Yayın taslakları
│   ├── model_card.md
│   ├── label_mapping.md
│   └── acceptance.md
├── logs/                  # Çalışma zamanında üretilen ECS JSONL
├── models/                # metrics.json; yerel model.pkl Git dışında tutulur
├── scripts/               # False-positive benchmark ve capture aracı
├── simulator/             # Docker demo trafik üreticisi
├── src/
│   ├── api/               # FastAPI, Pydantic ve SQLAlchemy
│   ├── capture/           # Scapy dinleyici; CLI: python -m src.sniffer
│   ├── detection/         # Özellik sözleşmesi, fallback model ve triyaj
│   └── siem/              # ECS JSONL ve webhook
├── tests/                 # api, capture, detection, siem, data, simulator, ui
├── ui/                    # PyQt5 canlı SOC paneli
├── docker-compose.yml
├── Dockerfile
└── .env.example
```

Ek belgeler: [gereksinim izlenebilirliği](isterler.md), [etiket eşlemesi](docs/label_mapping.md), [kabul kaydı](docs/acceptance.md). Lisans: [MIT](LICENSE).

## Yazar ve İletişim

**Emirhan Talha Balcı**

- GitHub: [Emirhanblc](https://github.com/Emirhanblc)
- Portföy: [emirhantalhabalci.com](https://emirhantalhabalci.com)
- LinkedIn: [emirhan-talha-b](https://www.linkedin.com/in/emirhan-talha-b-886b2b265/)
