# CheckProxy — Gelişmiş Proxy Platformu Yol Haritası (`TODO.md`)

**Seçilen Temel Proje:** `CheckProxy` (`C:\Users\otto\CheckProxy` — `cdprf/CheckProxy`, C# / .NET)
**Hedef:** Mevcut `Spectre.Console` + `System.CommandLine` tabanlı CLI aracını; **Console (TUI/CLI)** ve **Embedded Web UI (Kestrel + Canlı Dashboard)** arayüzlerinden yönetilebilen, tam teşekküllü bir **Proxy Finder + Pool + Checker + Router** platformuna dönüştürmek.

---

## Faz 0 — Mevcut Kod Tabanı İyileştirmeleri (Temel Temizlik)
- [ ] `CheckProxy.csproj` hedefini `.NET 8.0` (LTS) veya `.NET 7.0` SDK'ya yükselt ve `Microsoft.NET.Sdk.Web` (Kestrel + Minimal API + SignalR) desteğini ekle.
- [ ] `ProxyInfo.cs` içindeki bozuk `<summary>` XML etiketini düzelt; `LatencyMs`, `LastCheckedUtc`, `Score`, `FailCount`, `Source`, `SupportsConnect`, `SocksVersion` alanlarını ekle.
- [ ] `ProxyChecker.cs` içindeki hataları gider:
  - [ ] `Program.cs`'den gelen `--timeout` değerini `ProxyChecker` içine gerçekten geçir (şu an sabit `5000 ms` kullanıyor).
  - [ ] Her istekte `new HttpClient()` açmak yerine `IHttpClientFactory` / paylaşımlı `SocketsHttpHandler` kullan (port/socket tükenmesini önlemek için).
  - [ ] `Program.cs` içindeki paralel `CheckProxiesFromFile` döngüsünde `Spectre.Console` `Table.AddRow(...)` çağrısını thread-safe hale getir (`Channel` / `ConcurrentBag` + `AnsiConsole.Live`).
- [ ] Çekirdek kütüphaneyi (`CheckProxy.Core`) CLI ve Web UI'dan ayır (temiz katmanlı mimari).

---

## 1. Proxy Finder (Otomatik Kaynak Keşfi & Toplayıcı)
- [ ] **Çoklu Kaynak Sağlayıcı (`IProxySource`):**
  - [ ] Açık kaynaklı GitHub/HTTP ham liste kaynakları (HTTP, HTTPS, SOCKS4, SOCKS5) için yapılandırılabilir kaynak listesi (`sources.json`).
  - [ ] Web sayfalarından / metin akışlarından regex + port doğrulamasıyla `ip:port` ve `scheme://user:pass@ip:port` ayıklama (Scraper/Parser).
  - [ ] Yerel dosya (`.txt`, `.csv`, `.json`) ve panodan / URL'den içe aktarma.
- [ ] **Zamanlanmış Toplama (Scheduler):**
  - [ ] Belirlenen aralıklarla (ör. her 15 dakikada bir) otomatik yeni proxy taraması.
  - [ ] Tekilleştirme (Deduplication): `Address + Protocol` bazlı çakışma engelleme ve kara liste (bogon/private IP filtreleme).
- [ ] **Coğrafi & ASN Zenginleştirme:**
  - [ ] Ülke/Şehir/ASN bilgisini toplu veya önbellekli (`GeoIP` / yerel DB + `ip-api` fallback) çekerek API rate-limit'e takılmama.

---

## 2. Proxy Checker (Yüksek Hızlı Çoklu Protokol Doğrulayıcı)
- [ ] **Tam Protokol Doğrulama:**
  - [ ] **HTTP**, **HTTPS (`CONNECT` tüneli)**, **SOCKS4 / SOCKS4a**, **SOCKS5** (anonim + `user:pass` kimlik doğrulamalı) destekleri.
  - [ ] Gerçek hedef doğrulama (Judge endpoint'leri: kendi hafif HTTP/IP yankı servisi + `httpbin` / `ipify` / özel hedef URL testi).
- [ ] **Detaylı Kalite Ölçümü:**
  - [ ] **Gecikme (Latency ms)**, **TTFB**, **Hız/Bant Genişliği** ve **Stabilite Skoru (0–100)**.
  - [ ] **Anonimlik Seviyesi:** `Elite` (High Anonymous), `Anonymous`, `Transparent` tespiti (sızan başlık analizi: `X-Forwarded-For`, `Via`, `X-Real-IP`).
  - [ ] **Hedef Bazlı Test:** Kullanıcının verdiği özel URL'e (ör. Google, Cloudflare, özel API) erişip erişemediğini test etme (Cloudflare/CAPTCHA/ban kontrolü).
- [ ] **Yüksek Eşzamanlılık Motoru:**
  - [ ] `Channel<T>` + ayarlanabilir worker sayısı (ör. 100–500 eşzamanlı kontrol), iptal (`CancellationToken`) ve canlı ilerleme raporu.

---

## 3. Proxy Pool (Akıllı Havuz & Sağlık Yönetimi)
- [ ] **Kalıcı Depolama (Persistence):**
  - [ ] **SQLite** (veya LiteDB) ile havuzdaki tüm proxy'lerin geçmişi, başarı/hata sayıları, son kontrol zamanı ve puanlarının saklanması.
- [ ] **Sağlık & Yaşam Döngüsü (Health Lifecycle):**
  - [ ] Arka plan `HealthMonitor`: Havuzdaki aktif proxy'leri periyodik olarak yeniden kontrol et.
  - [ ] **Circuit Breaker & Karantina:** Ardışık `N` hata veren proxy'yi geçici karantinaya al; düzelmezse havuzdan otomatik temizle.
  - [ ] Dinamik **Puanlama (Scoring)**: `Latency + Uptime + Anonymity + Recency` formülüyle en iyi proxy'leri üstte tut.
- [ ] **Filtreleme & Segmentasyon:**
  - [ ] Ülke (`TR`, `US`, `DE` vb.), Protokol (`SOCKS5`, `HTTP`), Anonimlik (`Elite`) ve Maksimum Gecikme (`< 300ms`) etiketlerine göre sanal alt havuzlar (tags/pools).

---

## 4. Proxy Router (Yerel Gateway & Akıllı Yönlendirici)
- [ ] **Yerel Proxy Sunucuları (Local Listeners):**
  - [ ] Tek bir yerel port üzerinden **HTTP/HTTPS CONNECT** (ör. `127.0.0.1:8888`) ve **SOCKS5** (ör. `127.0.0.1:1080`) sunucusu açma.
  - [ ] İsteğe bağlı yerel kimlik doğrulama ve LAN'dan erişim ayarı.
- [ ] **Rotasyon & Yönlendirme Stratejileri:**
  - [ ] **Round-Robin** (sırayla değiştirme)
  - [ ] **Least-Latency / Best-Score** (en hızlı/sağlıklı proxy'yi seçme)
  - [ ] **Random Weighted** (puana göre ağırlıklı rastgele)
  - [ ] **Sticky Session (Oturum Sabitleme):** Aynı hedef domain veya belirli süre (`X` dakika) için aynı çıkış IP'sini koruma.
  - [ ] **Kural Tabanlı Yönlendirme (Routing Rules):** Domain/ülke/protokol kuralları (ör. `*.example.com -> sadece DE + Elite + SOCKS5`; yerel adresler `DIRECT`).
- [ ] **Otomatik Failover & Retry:**
  - [ ] Upstream proxy bağlantısı koparsa veya zaman aşımına uğrarsa, istemciye hata döndürmeden milisaniyeler içinde havuzdaki bir sonraki sağlıklı proxy üzerinden isteği yeniden deneme.
- [ ] **Trafik & İstatistik İzleme:**
  - [ ] Aktif bağlantılar, toplam veri transferi (RX/TX), başarı oranı ve saniyelik istek grafiği.

---

## 5. Console (CLI / TUI) & Web UI Arabirimleri

### A. Console (CLI + Canlı TUI)
- [ ] **Alt Komutlar (`System.CommandLine`):**
  - [ ] `checkproxy check <addr | --file>` — Tekil veya toplu kontrol (mevcut özellik geliştirilmiş hali)
  - [ ] `checkproxy find` — Kaynaklardan proxy topla ve havuza ekle
  - [ ] `checkproxy pool list|clean|export` — Havuz yönetimi ve JSON/CSV/TXT dışa aktarma
  - [ ] `checkproxy serve --http 8888 --socks 1080 --web 5050` — Router + Web UI + Arka plan Worker'larını tek komutla başlat
  - [ ] `checkproxy tui` — `Spectre.Console` ile canlı terminal dashboard'u (aktif havuz, router trafiği, anlık log)

### B. Web UI (Embedded ASP.NET Core Dashboard)
- [ ] **Tek Binary İçinde Gömülü Web Sunucusu (`http://localhost:5050`):**
  - [ ] Dışarıdan veritabanı veya ayrı Node/IIS kurulumu gerektirmeyen gömülü modern arayüz (SPA / HTMX / Tailwind veya Alpine.js).
- [ ] **Web UI Sayfaları:**
  - [ ] **Dashboard (Genel Bakış):** Toplam/aktif proxy sayısı, ortalama gecikme, aktif Router portları, canlı trafik ve başarı oranı grafikleri (SignalR/WebSocket ile anlık).
  - [ ] **Proxy Pool Tablosu:** Ülke bayrağı, protokol, anonimlik, gecikme, skor, kaynak; canlı arama, filtreleme, tek tıkla "Test Et", "Sil", "Router'a Sabitle".
  - [ ] **Finder & Sources:** Kaynak URL yönetimi, tek tıkla "Şimdi Tara", zamanlayıcı ayarları.
  - [ ] **Router & Rules:** HTTP/SOCKS5 port başlat/durdur, rotasyon modu seçimi, domain/ülke bazlı yönlendirme kuralları, canlı istek günlüğü (Live Request Log).
  - [ ] **API & Export:** REST API (`/api/proxies`, `/api/router/stats`, `/api/check`) + Swagger/OpenAPI + tek tıkla `curl` / tarayıcı uzantısı / SwitchyOmega / Proxifier uyumlu dışa aktarım.

---

## 6. Dağıtım & Kalite
- [ ] Birim ve entegrasyon testleri (`CheckProxy.Tests`: parser, anonymity tespiti, router failover).
- [ ] Tek dosya yayınlama (`win-x64`, `linux-x64`) + isteğe bağlı Windows Service / Docker desteği.
