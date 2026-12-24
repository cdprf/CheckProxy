using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Threading.Channels;

namespace CheckProxy.Core;

public class ProxyCheckerService
{
    private static readonly HttpClient DirectHttp = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        MaxConnectionsPerServer = 32
    })
    { Timeout = TimeSpan.FromSeconds(6) };

    private static readonly ConcurrentDictionary<string, (string Country, string Code, string Asn, string Isp, ProxyIpType IpType)> GeoCache = LoadGeoCache();
    private static readonly string GeoCachePath = Path.Combine(AppContext.BaseDirectory, "data", "geocache.json");
    private static readonly object GeoSaveLock = new();
    private static string? _localPublicIp;
    private static DateTime _localIpFetchedAt = DateTime.MinValue;

    private static ConcurrentDictionary<string, (string Country, string Code, string Asn, string Isp, ProxyIpType IpType)> LoadGeoCache()
    {
        var dict = new ConcurrentDictionary<string, (string, string, string, string, ProxyIpType)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var path = Path.Combine(AppContext.BaseDirectory, "data", "geocache.json");
            if (File.Exists(path))
            {
                var parsed = JsonSerializer.Deserialize<Dictionary<string, string[]>>(File.ReadAllText(path));
                if (parsed != null)
                {
                    foreach (var kv in parsed)
                    {
                        if (kv.Value.Length >= 5 && Enum.TryParse<ProxyIpType>(kv.Value[4], true, out var ipt))
                            dict[kv.Key] = (kv.Value[0], kv.Value[1], kv.Value[2], kv.Value[3], ipt);
                        else if (kv.Value.Length >= 3)
                            dict[kv.Key] = (kv.Value[0], kv.Value[1], kv.Value[2], "", ClassifyIpType(kv.Value[2], "", false, false));
                    }
                }
            }
        }
        catch { }
        return dict;
    }

    public static ProxyIpType ClassifyIpType(string? asn, string? isp, bool isMobile, bool isHosting)
    {
        if (isMobile) return ProxyIpType.Mobile;
        var combined = $"{asn} {isp}".ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(combined)) return ProxyIpType.Unknown;

        string[] mobileKw = { "mobile", "cellular", "wireless", "lte", "4g", "5g", "vodafone", "turkcell", "t-mobile", "verizon wireless", "att mobility", "orange ", "telefonica", "o2 ", "mts ", "beeline", "megafon", "jio", "airtel", "docomo", "softbank", "kddi", "china mobile", "china unicom", "avea", "turk telekom mobil" };
        foreach (var kw in mobileKw)
            if (combined.Contains(kw, StringComparison.Ordinal)) return ProxyIpType.Mobile;

        if (isHosting) return ProxyIpType.Datacenter;

        string[] dcKw = { "amazon", "aws", "google", "microsoft", "azure", "digitalocean", "hetzner", "ovh", "linode", "akamai", "vultr", "contabo", "oracle", "cloudflare", "m247", "leaseweb", "choopa", "datacamp", "scaleway", "upcloud", "hostinger", "ionos", "kamatera", "serverius", "cogent", "psychz", "quadranet", "rackspace", "softlayer", "alibaba", "tencent", "datacenter", "data center", "cloud", "vps", "hosting", "colocation", "server" };
        foreach (var kw in dcKw)
            if (combined.Contains(kw, StringComparison.Ordinal)) return ProxyIpType.Datacenter;

        return ProxyIpType.Residential;
    }

    private static void SaveGeoCache()
    {
        lock (GeoSaveLock)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(GeoCachePath)!);
                var serializable = GeoCache.ToDictionary(kv => kv.Key, kv => new[] { kv.Value.Country, kv.Value.Code, kv.Value.Asn, kv.Value.Isp, kv.Value.IpType.ToString() });
                File.WriteAllText(GeoCachePath, JsonSerializer.Serialize(serializable));
            }
            catch { }
        }
    }

    public static async Task<string?> GetLocalPublicIpAsync(CancellationToken ct = default)
    {
        if (!string.IsNullOrEmpty(_localPublicIp) && (DateTime.UtcNow - _localIpFetchedAt).TotalMinutes < 30)
            return _localPublicIp;

        try
        {
            var ip = (await DirectHttp.GetStringAsync("https://api.ipify.org", ct)).Trim();
            if (IPAddress.TryParse(ip, out _))
            {
                _localPublicIp = ip;
                _localIpFetchedAt = DateTime.UtcNow;
            }
        }
        catch { }

        return _localPublicIp;
    }

    public async Task<ProxyEntry> CheckAsync(
        ProxyEntry candidate,
        int timeoutMs = 5000,
        string testUrl = "http://httpbin.org/headers",
        bool detectProtocolIfUnknown = false,
        CancellationToken ct = default,
        bool requireHttpsVerify = false)
    {
        var entry = new ProxyEntry
        {
            Host = candidate.Host,
            Port = candidate.Port,
            Protocol = candidate.Protocol,
            Username = candidate.Username,
            Password = candidate.Password,
            Source = candidate.Source,
            Pinned = candidate.Pinned,
            Tier = candidate.Tier,
            IsAlive = candidate.IsAlive,
            IpType = candidate.IpType,
            Isp = candidate.Isp,
            Tags = new List<string>(candidate.Tags),
            TotalBytesTransferred = candidate.TotalBytesTransferred,
            MinLatencyMs = candidate.MinLatencyMs,
            MaxLatencyMs = candidate.MaxLatencyMs,
            LastSuccessUtc = candidate.LastSuccessUtc,
            AddedUtc = candidate.AddedUtc,
            SuccessCount = candidate.SuccessCount,
            FailCount = candidate.FailCount,
            ConsecutiveFails = candidate.ConsecutiveFails,
            LastCheckedUtc = DateTime.UtcNow
        };

        var sw = Stopwatch.StartNew();

        try
        {
            if (detectProtocolIfUnknown)
            {
                if (await ProbeSocks5HandshakeAsync(entry.Host, entry.Port, timeoutMs, ct))
                    entry.Protocol = ProxyProtocol.Socks5;
            }

            var proxyUri = ToWebProxyUri(entry);
            var webProxy = new WebProxy(proxyUri);
            if (!string.IsNullOrWhiteSpace(entry.Username))
                webProxy.Credentials = new NetworkCredential(entry.Username, entry.Password ?? "");

            bool tlsMitmDetected = false;
            using var handler = new SocketsHttpHandler
            {
                Proxy = webProxy,
                UseProxy = true,
                UseCookies = false,
                MaxConnectionsPerServer = 1,
                EnableMultipleHttp2Connections = false,
                PooledConnectionLifetime = TimeSpan.Zero,
                ConnectTimeout = TimeSpan.FromMilliseconds(timeoutMs),
                AllowAutoRedirect = false,
                SslOptions = new System.Net.Security.SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (_, _, _, sslErrors) =>
                    {
                        if (sslErrors != System.Net.Security.SslPolicyErrors.None)
                        {
                            tlsMitmDetected = true;
                            return false;
                        }
                        return true;
                    }
                }
            };

            using var client = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromMilliseconds(timeoutMs)
            };

            using var resp = await client.GetAsync(testUrl, ct);
            sw.Stop();
            entry.LatencyMs = (int)sw.ElapsedMilliseconds;

            if (!resp.IsSuccessStatusCode)
            {
                MarkFail(entry, $"HTTP {(int)resp.StatusCode}");
                return entry;
            }

            var body = await ReadBodyCappedAsync(resp.Content, 32 * 1024, ct);
            entry.IsAlive = true;
            entry.SuccessCount++;
            entry.ConsecutiveFails = 0;
            entry.IsQuarantined = false;
            entry.QuarantinedAtUtc = null;
            entry.Tier = PoolTier.Working;
            entry.TrashedAtUtc = null;
            entry.LastSuccessUtc = DateTime.UtcNow;
            if (entry.LatencyMs > 0)
            {
                if (entry.MinLatencyMs == 0 || entry.LatencyMs < entry.MinLatencyMs) entry.MinLatencyMs = entry.LatencyMs;
                if (entry.LatencyMs > entry.MaxLatencyMs) entry.MaxLatencyMs = entry.LatencyMs;
            }
            entry.LastError = string.Empty;

            // Try to parse httpbin /headers JSON for anonymity & outgoing IP
            ParseJudgeBody(entry, body, await GetLocalPublicIpAsync(ct));

            // Test HTTPS CONNECT capability + TLS integrity if HTTP succeeded
            if (entry.Protocol == ProxyProtocol.Http)
            {
                if (await ProbeHttpsConnectAsync(client, ct))
                {
                    entry.Protocol = ProxyProtocol.Https;
                    entry.TlsVerified = !tlsMitmDetected;
                    if (tlsMitmDetected && !entry.Tags.Contains("tls_mitm"))
                        entry.Tags.Add("tls_mitm");
                }
                else if (requireHttpsVerify)
                {
                    entry.SuccessCount = Math.Max(0, entry.SuccessCount - 1);
                    MarkFail(entry, "HTTPS CONNECT failed");
                    return entry;
                }
            }
            else if (entry.Protocol == ProxyProtocol.Socks5)
            {
                entry.SupportsUdp = await ProbeSocks5UdpAsync(entry.Host, entry.Port, timeoutMs, ct);
                if (entry.SupportsUdp && !entry.Tags.Contains("udp_ok"))
                    entry.Tags.Add("udp_ok");
            }

            if (!string.IsNullOrWhiteSpace(entry.OutgoingIp))
            {
                var geo = await GetGeoAsync(entry.OutgoingIp, ct);
                entry.Country = geo.Country;
                entry.CountryCode = geo.Code;
                entry.Asn = geo.Asn;
                entry.Isp = geo.Isp;
                entry.IpType = geo.IpType;
            }
            else if (entry.IpType == ProxyIpType.Unknown && !string.IsNullOrWhiteSpace(entry.Asn))
            {
                entry.IpType = ClassifyIpType(entry.Asn, entry.Isp, false, false);
            }
            else if (IPAddress.TryParse(entry.Host, out _))
            {
                var geo = await GetGeoAsync(entry.Host, ct);
                entry.Country = geo.Country;
                entry.CountryCode = geo.Code;
                entry.Asn = geo.Asn;
            }

            entry.RecalculateScore();
            return entry;
        }
        catch (Exception ex)
        {
            sw.Stop();
            entry.LatencyMs = (int)sw.ElapsedMilliseconds;
            MarkFail(entry, ex.GetType().Name + ": " + ex.Message.Split('\n')[0]);
            return entry;
        }
    }

    public async Task<List<ProxyEntry>> CheckBatchAsync(
        IEnumerable<ProxyEntry> candidates,
        int concurrency,
        int timeoutMs,
        string testUrl,
        Action<ProxyEntry, int, int>? onProgress = null,
        CancellationToken ct = default,
        bool requireHttpsVerify = false,
        bool collectResults = true)
    {
        var list = candidates as IList<ProxyEntry> ?? candidates.ToList();
        var results = collectResults ? new ConcurrentBag<ProxyEntry>() : null;
        var channel = Channel.CreateUnbounded<ProxyEntry>();
        foreach (var c in list)
            await channel.Writer.WriteAsync(c, ct);
        channel.Writer.Complete();

        int completed = 0;
        int total = list.Count;
        int workers = Math.Clamp(concurrency, 1, Math.Max(1, total));

        var tasks = Enumerable.Range(0, workers).Select(_ => Task.Run(async () =>
        {
            await foreach (var item in channel.Reader.ReadAllAsync(ct))
            {
                var checkedItem = await CheckAsync(item, timeoutMs, testUrl, detectProtocolIfUnknown: false, ct, requireHttpsVerify);
                results?.Add(checkedItem);
                int done = Interlocked.Increment(ref completed);
                onProgress?.Invoke(checkedItem, done, total);
            }
        }, ct));

        await Task.WhenAll(tasks);
        return results?.ToList() ?? new List<ProxyEntry>();
    }

    private static async Task<string> ReadBodyCappedAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct);
        var buffer = new byte[Math.Min(maxBytes, 8192)];
        using var ms = new MemoryStream();
        int read;
        while (ms.Length < maxBytes && (read = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, maxBytes - (int)ms.Length)), ct)) > 0)
        {
            ms.Write(buffer, 0, read);
        }
        return System.Text.Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static Uri ToWebProxyUri(ProxyEntry e)
    {
        var scheme = e.Protocol == ProxyProtocol.Https ? "http" : e.Protocol.ToString().ToLowerInvariant();
        return string.IsNullOrWhiteSpace(e.Username)
            ? new Uri($"{scheme}://{e.Host}:{e.Port}")
            : new Uri($"{scheme}://{e.Username}:{e.Password}@{e.Host}:{e.Port}");
    }

    private static void MarkFail(ProxyEntry entry, string reason)
    {
        entry.FailCount++;
        entry.ConsecutiveFails++;
        entry.IsAlive = false;
        if (entry.Tier == PoolTier.Working)
            entry.Tier = PoolTier.Discovered;
        entry.LastError = reason.Length > 120 ? reason[..120] : reason;
        entry.RecalculateScore();
    }

    private static void ParseJudgeBody(ProxyEntry entry, string body, string? localIp)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.TryGetProperty("origin", out var originProp))
                entry.OutgoingIp = (originProp.GetString() ?? "").Split(',')[0].Trim();

            if (root.TryGetProperty("headers", out var headersProp) && headersProp.ValueKind == JsonValueKind.Object)
            {
                var keys = new List<string>();
                bool hasForwardHeader = false;
                bool leaksLocalIp = false;

                foreach (var prop in headersProp.EnumerateObject())
                {
                    keys.Add(prop.Name);
                    var val = prop.Value.GetString() ?? "";
                    if (prop.Name.Equals("X-Forwarded-For", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("Via", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("Forwarded", StringComparison.OrdinalIgnoreCase) ||
                        prop.Name.Equals("X-Real-IP", StringComparison.OrdinalIgnoreCase))
                    {
                        hasForwardHeader = true;
                        if (!string.IsNullOrEmpty(localIp) && val.Contains(localIp, StringComparison.OrdinalIgnoreCase))
                            leaksLocalIp = true;
                    }
                }

                entry.AdditionalHeaders = string.Join(", ", keys.Take(8));
                if (leaksLocalIp)
                    entry.Anonymity = AnonymityLevel.Transparent;
                else if (hasForwardHeader)
                    entry.Anonymity = AnonymityLevel.Anonymous;
                else
                    entry.Anonymity = AnonymityLevel.Elite;
            }
        }
        catch
        {
            if (entry.Anonymity == AnonymityLevel.Unknown)
                entry.Anonymity = AnonymityLevel.Anonymous;
        }
    }

    private static async Task<bool> ProbeHttpsConnectAsync(HttpClient client, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(3500);
            using var resp = await client.GetAsync("https://api.ipify.org", cts.Token);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<bool> ProbeSocks5HandshakeAsync(string host, int port, int timeoutMs, CancellationToken ct)
    {
        try
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Math.Min(timeoutMs, 2500));
            await tcp.ConnectAsync(host, port, cts.Token);
            var stream = tcp.GetStream();
            await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, cts.Token);
            var buf = new byte[2];
            int read = await stream.ReadAsync(buf, cts.Token);
            return read == 2 && buf[0] == 0x05;
        }
        catch
        {
            return false;
        }
    }

    private static async Task<(string Country, string Code, string Asn, string Isp, ProxyIpType IpType)> GetGeoAsync(string ip, CancellationToken ct)
    {
        if (GeoCache.TryGetValue(ip, out var cached))
            return cached;

        try
        {
            var json = await DirectHttp.GetStringAsync($"http://ip-api.com/json/{ip}?fields=status,country,countryCode,as,isp,org,mobile,hosting", ct);
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (r.TryGetProperty("status", out var st) && st.GetString() == "success")
            {
                var c = r.TryGetProperty("country", out var cp) ? (cp.GetString() ?? "") : "";
                var cc = r.TryGetProperty("countryCode", out var ccp) ? (ccp.GetString() ?? "") : "";
                var asn = r.TryGetProperty("as", out var ap) ? (ap.GetString() ?? "") : "";
                var isp = r.TryGetProperty("isp", out var iprop) ? (iprop.GetString() ?? "") : "";
                var org = r.TryGetProperty("org", out var oprop) ? (oprop.GetString() ?? "") : "";
                bool isMobile = r.TryGetProperty("mobile", out var mp) && mp.ValueKind == JsonValueKind.True;
                bool isHosting = r.TryGetProperty("hosting", out var hp) && hp.ValueKind == JsonValueKind.True;
                var fullIsp = string.IsNullOrWhiteSpace(isp) ? org : isp;
                var ipType = ClassifyIpType(asn, $"{fullIsp} {org}", isMobile, isHosting);
                var res = (c, cc, asn, fullIsp, ipType);
                GeoCache[ip] = res;
                SaveGeoCache();
                return res;
            }
        }
        catch { }

        return ("", "", "", "", ProxyIpType.Unknown);
    }

    /// <summary>
    /// Measures real download throughput (KB/s) and checks Cloudflare / Google WAF compatibility.
    /// </summary>
    public async Task<ProxyEntry> RunQualityBenchmarkAsync(ProxyEntry candidate, int timeoutMs = 8000, CancellationToken ct = default)
    {
        var proxyUri = ToWebProxyUri(candidate);
        var webProxy = new WebProxy(proxyUri);
        if (!string.IsNullOrWhiteSpace(candidate.Username))
            webProxy.Credentials = new NetworkCredential(candidate.Username, candidate.Password ?? "");

        bool tlsError = false;
        using var handler = new SocketsHttpHandler
        {
            Proxy = webProxy,
            UseProxy = true,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectTimeout = TimeSpan.FromMilliseconds(timeoutMs),
            SslOptions = new System.Net.Security.SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, _, _, errs) =>
                {
                    if (errs != System.Net.Security.SslPolicyErrors.None) { tlsError = true; return false; }
                    return true;
                }
            }
        };

        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };

        // 1. Bandwidth test (32 KB payload)
        try
        {
            var sw = Stopwatch.StartNew();
            var bytes = await client.GetByteArrayAsync("http://httpbin.org/bytes/32768", ct);
            sw.Stop();
            if (bytes.Length > 0 && sw.Elapsed.TotalSeconds > 0)
                candidate.BandwidthKbps = Math.Round((bytes.Length / 1024.0) / sw.Elapsed.TotalSeconds, 1);
        }
        catch { }

        // 2. Cloudflare WAF probe
        try
        {
            using var cfResp = await client.GetAsync("https://www.cloudflare.com/cdn-cgi/trace", ct);
            if (cfResp.IsSuccessStatusCode && !candidate.Tags.Contains("cf_ok"))
                candidate.Tags.Add("cf_ok");
        }
        catch { }

        // 3. Google 204 probe
        try
        {
            using var gResp = await client.GetAsync("https://www.google.com/generate_204", ct);
            if ((int)gResp.StatusCode == 204 && !candidate.Tags.Contains("google_ok"))
                candidate.Tags.Add("google_ok");
        }
        catch { }

        candidate.TlsVerified = !tlsError;
        candidate.RecalculateScore();
        return candidate;
    }

    private static async Task<bool> ProbeSocks5UdpAsync(string host, int port, int timeoutMs, CancellationToken ct)
    {
        try
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Math.Min(timeoutMs, 2500));
            await tcp.ConnectAsync(host, port, cts.Token);
            var stream = tcp.GetStream();
            await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, cts.Token);
            var greet = new byte[2];
            if (await stream.ReadAsync(greet, cts.Token) < 2 || greet[0] != 0x05 || greet[1] != 0x00)
                return false;

            // CMD = 0x03 (UDP ASSOCIATE)
            await stream.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, cts.Token);
            var resp = new byte[4];
            int r = await stream.ReadAsync(resp, cts.Token);
            return r >= 2 && resp[0] == 0x05 && resp[1] == 0x00;
        }
        catch { return false; }
    }
}
