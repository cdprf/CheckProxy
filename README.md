# CheckProxy

**CheckProxy v3.2** is a high-performance Proxy Finder, Pool Manager, Checker, HTTP/HTTPS/SOCKS5 Router, and Embedded Web Command HUD built with .NET 7.

---

## Screenshots

### Proxy Pool & Pagination
![Proxy Pool](docs/screenshots/pool.png)

### Finder & Sources (Last Fetched / Last Tested Tracking)
![Finder & Sources](docs/screenshots/finder.png)

### Analytics, Telemetry & Country/IP Matrix
![Analytics & Matrix](docs/screenshots/analytics.png)

### Router, Virtual Gateways & Domain Rules
![Router & Gateways](docs/screenshots/router.png)

---

## Key Features

- **Proxy Finder & Sources**: Fetch proxies from configurable HTTP, SOCKS4, SOCKS5, JSON API, and HTML table sources, scan local tunnels (Tor/V2Ray) or CIDR ranges, and track **Found / Alive**, **Yield %**, **Last Fetched**, and **Last Tested** timestamps per source.
- **Tiered Proxy Pool**: Automatically classifies proxies into **Working**, **Discovered**, and **Trash** tiers with quarantine recovery, VIP/paid pinning, tagging, GeoIP/ASN/IP-type classification (`Mobile`, `Residential`, `Datacenter`), and 200-item pagination.
- **High-Concurrency Checker**: Tests HTTP, HTTPS (`CONNECT` + TLS MITM detection), SOCKS4, and SOCKS5 (including UDP associate) with capped response reads and low-memory Workstation GC.
- **HTTP & SOCKS5 Router**: Local proxy gateway (`:8888` HTTP, `:1080` SOCKS5) with rotation strategies (`BestScore`, `LeastLatency`, `RoundRobin`, `RandomWeighted`, `StickyDomain`), multi-port virtual gateways, and domain routing rules.
- **Request Lab & Analytics**: Test raw HTTP requests directly or via the pool/router, generate cURL/wget/PowerShell/Python snippets, and inspect 60-minute telemetry, top bandwidth proxies, and all-time popular ports.
- **Service Emulation & Sync Publishers**: Built-in mock endpoints (`httpbin`, `ipify`, `ip-api`, `OpenAI`, proxy rental APIs) and scheduled export publishers.
- **Embedded Web UI & Tray/Service Modes**: Single-file executable with embedded `wwwroot` assets, Windows System Tray mode, Console TUI, and Windows Service support.

---

## Building from Source

### Prerequisites
- [.NET 7 SDK](https://dotnet.microsoft.com/download/dotnet/7.0) (Windows)

### Self-Contained Single-File Build
Run the included batch script to produce a standalone `publish\CheckProxy.exe`:

```bat
build-singlefile.bat
```

### Standard CLI Build
```bash
dotnet build -c Release
```

---

## Usage

### Start Router, Embedded Web UI & Background Monitor
```bash
CheckProxy serve --http 8888 --socks 1080 --web 5050 --open
```

### System Tray Mode
```bash
CheckProxy tray
```

### Interactive Console TUI
```bash
CheckProxy tui
```

### Check a Single Proxy or File
```bash
CheckProxy 192.168.1.100:8080
CheckProxy --file proxies.txt --timeout 5000
```

### Help
```bash
CheckProxy --help
```

---

## License

CheckProxy is licensed under the [MIT License](LICENSE.txt).
