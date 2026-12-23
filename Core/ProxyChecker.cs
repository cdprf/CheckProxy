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

    private static readonly ConcurrentDictionary<string, (string Country, string Code, string Asn)> GeoCache = new(StringComparer.OrdinalIgnoreCase);
    private static string? _localPublicIp;
    private static DateTime _localIpFetchedAt = DateTime.MinValue;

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
        CancellationToken ct = default)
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

            var proxyUri = new Uri(entry.UriString);
            var webProxy = new WebProxy(proxyUri);
            if (!string.IsNullOrWhiteSpace(entry.Username))
                webProxy.Credentials = new NetworkCredential(entry.Username, entry.Password ?? "");

            using var handler = new SocketsHttpHandler
            {
                Proxy = webProxy,
                UseProxy = true,
                PooledConnectionLifetime = TimeSpan.Zero,
                ConnectTimeout = TimeSpan.FromMilliseconds(timeoutMs),
                AllowAutoRedirect = false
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

            var body = await resp.Content.ReadAsStringAsync(ct);
            entry.IsAlive = true;
            entry.SuccessCount++;
            entry.ConsecutiveFails = 0;
            entry.IsQuarantined = false;
            entry.LastError = string.Empty;

            // Try to parse httpbin /headers JSON for anonymity & outgoing IP
            ParseJudgeBody(entry, body, await GetLocalPublicIpAsync(ct));

            // Test HTTPS CONNECT capability if HTTP succeeded
            if (entry.Protocol == ProxyProtocol.Http && await ProbeHttpsConnectAsync(client, ct))
                entry.Protocol = ProxyProtocol.Https;

            if (!string.IsNullOrWhiteSpace(entry.OutgoingIp))
            {
                var geo = await GetGeoAsync(entry.OutgoingIp, ct);
                entry.Country = geo.Country;
                entry.CountryCode = geo.Code;
                entry.Asn = geo.Asn;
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
        CancellationToken ct = default)
    {
        var list = candidates.ToList();
        var results = new ConcurrentBag<ProxyEntry>();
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
                var checkedItem = await CheckAsync(item, timeoutMs, testUrl, detectProtocolIfUnknown: false, ct);
                results.Add(checkedItem);
                int done = Interlocked.Increment(ref completed);
                onProgress?.Invoke(checkedItem, done, total);
            }
        }, ct));

        await Task.WhenAll(tasks);
        return results.ToList();
    }

    private static void MarkFail(ProxyEntry entry, string reason)
    {
        entry.IsAlive = false;
        entry.FailCount++;
        entry.ConsecutiveFails++;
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

    private static async Task<(string Country, string Code, string Asn)> GetGeoAsync(string ip, CancellationToken ct)
    {
        if (GeoCache.TryGetValue(ip, out var cached))
            return cached;

        try
        {
            var json = await DirectHttp.GetStringAsync($"http://ip-api.com/json/{ip}?fields=status,country,countryCode,as", ct);
            using var doc = JsonDocument.Parse(json);
            var r = doc.RootElement;
            if (r.TryGetProperty("status", out var st) && st.GetString() == "success")
            {
                var c = r.TryGetProperty("country", out var cp) ? (cp.GetString() ?? "") : "";
                var cc = r.TryGetProperty("countryCode", out var ccp) ? (ccp.GetString() ?? "") : "";
                var asn = r.TryGetProperty("as", out var ap) ? (ap.GetString() ?? "") : "";
                var res = (c, cc, asn);
                GeoCache[ip] = res;
                return res;
            }
        }
        catch { }

        return ("", "", "");
    }
}
