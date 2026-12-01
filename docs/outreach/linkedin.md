# LinkedIn taslakları

Görsel: `assets/screenshots/soc-overview.png` (Sentinel SOC paneli).
Repo linkini yayınlarken `YOUR_GITHUB_URL` yerini gerçek adresle değiştirin.
Önerilen depo adı: `sentinel-ai-network-ids`.

## Türkçe

İmza tabanlı IDS, daha önce kataloglanmamış davranışı çoğu zaman kaçırır. Sentinel, canlı TCP/UDP başlıklarından özellik çıkarıp bunları CICIDS2017 ile eğitilmiş dört sınıflı bir Random Forest’a veriyor: Temiz, DDoS, Brute Force, Port Scan.

Yığın kısa:

- Scapy dinleyici — paket yükü okunmaz, yalnızca başlık
- FastAPI + PostgreSQL + Docker Compose karar ve kayıt katmanı
- PyQt5 Sentinel paneli — koyu SOC konsolu, demo moduyla API’siz açılır

Ayrılmış CICIDS2017 akış testinde doğruluk 0,989; sınıf F1 değerleri 0,97–0,99 aralığında. Bu sayı canlı paket başarısı değil. Eğitim akış özetidir, dinleyici tek paket ve bir saniyelik penceredir; bu yüzden model kartını da yazdım.

Sistem savunma amaçlıdır, trafik engellemez. Laboratuvar IDS’i — üretim SIEM’i değil.

Repo: YOUR_GITHUB_URL

#siberGuvenlik #makineOgrenmesi #python #fastapi #ids

## English

Signature-based IDS often misses behavior that was never catalogued. Sentinel classifies live TCP/UDP headers with a four-class Random Forest trained on CICIDS2017: benign, DDoS, brute force, and port scan.

The stack is small on purpose:

- Scapy listener — headers only, no payload inspection
- FastAPI + PostgreSQL + Docker Compose for decisions and storage
- PyQt5 Sentinel console — dark SOC UI, plus a `--demo` mode that runs without the API

Held-out CICIDS2017 flow accuracy is 0.989, with per-class F1 between 0.97 and 0.99. That is not a live-packet score. Training uses flow aggregates; the sniffer emits one packet plus a one-second window. The model card states the shift instead of hiding it.

Defensive only: it records and alerts, it does not block. A lab IDS, not a production SIEM.

Repo: YOUR_GITHUB_URL

#cybersecurity #machinelearning #python #fastapi #ids
