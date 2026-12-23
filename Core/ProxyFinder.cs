using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CheckProxy.Core;

public static class ProxyFinder
{
    private static readonly HttpClient Http = new(new SocketsHttpHandler
    {
        PooledConnectionLifetime = TimeSpan.FromMinutes(3)
    })
    { Timeout = TimeSpan.FromSeconds(15) };

    private static readonly Regex UriProxyRegex = new(
        @"(?<proto>https?|socks4a?|socks5h?)://(?:(?<user>[^:\s@]+):(?<pass>[^@\s]+)@)?(?<host>(?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}):(?<port>\d{2,5})",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex HostPortRegex = new(
        @"\b(?<host>(?:\d{1,3}\.){3}\d{1,3}):(?<port>\d{2,5})\b",
        RegexOptions.Compiled);

    // Matches HTML table rows like <td>1.2.3.4</td>...<td>8080</td>
    private static readonly Regex HtmlTableIpPortRegex = new(
        @"<td[^>]*>\s*(?<host>(?:\d{1,3}\.){3}\d{1,3})\s*</td>\s*(?:<td[^>]*>[^<]*</td>\s*){0,2}?<td[^>]*>\s*(?<port>\d{2,5})\s*</td>",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);

    public static List<ProxySourceConfig> GetDefaultSources() => new()
    {
        new ProxySourceConfig { Name = "TheSpeedX HTTP", Url = "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", DefaultProtocol = ProxyProtocol.Http, Enabled = true },
        new ProxySourceConfig { Name = "TheSpeedX SOCKS5", Url = "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", DefaultProtocol = ProxyProtocol.Socks5, Enabled = true },
        new ProxySourceConfig { Name = "TheSpeedX SOCKS4", Url = "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt", DefaultProtocol = ProxyProtocol.Socks4, Enabled = true },
        new ProxySourceConfig { Name = "Monosans HTTP", Url = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", DefaultProtocol = ProxyProtocol.Http, Enabled = true },
        new ProxySourceConfig { Name = "Monosans SOCKS5", Url = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt", DefaultProtocol = ProxyProtocol.Socks5, Enabled = true },
        new ProxySourceConfig { Name = "Monosans SOCKS4", Url = "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt", DefaultProtocol = ProxyProtocol.Socks4, Enabled = true },
        new ProxySourceConfig { Name = "Proxifly HTTP", Url = "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt", DefaultProtocol = ProxyProtocol.Http, Enabled = true },
        new ProxySourceConfig { Name = "Proxifly SOCKS5", Url = "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt", DefaultProtocol = ProxyProtocol.Socks5, Enabled = true },
        new ProxySourceConfig { Name = "Proxifly SOCKS4", Url = "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks4/data.txt", DefaultProtocol = ProxyProtocol.Socks4, Enabled = true },
        new ProxySourceConfig { Name = "ProxyScrape HTTP", Url = "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all", DefaultProtocol = ProxyProtocol.Http, Enabled = true },
        new ProxySourceConfig { Name = "ProxyScrape SOCKS5", Url = "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=10000&country=all", DefaultProtocol = ProxyProtocol.Socks5, Enabled = true },
        new ProxySourceConfig { Name = "ProxyScrape SOCKS4", Url = "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=10000&country=all", DefaultProtocol = ProxyProtocol.Socks4, Enabled = true },
        new ProxySourceConfig { Name = "Vakhov HTTP", Url = "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt", DefaultProtocol = ProxyProtocol.Http, Enabled = true },
        new ProxySourceConfig { Name = "Vakhov SOCKS5", Url = "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt", DefaultProtocol = ProxyProtocol.Socks5, Enabled = true },
        new ProxySourceConfig { Name = "Hookzof SOCKS5", Url = "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt", DefaultProtocol = ProxyProtocol.Socks5, Enabled = true },
        new ProxySourceConfig { Name = "Sunny9577 HTTP", Url = "https://sunny9577.github.io/proxy-scraper/generated/http_proxies.txt", DefaultProtocol = ProxyProtocol.Http, Enabled = true },
        new ProxySourceConfig { Name = "GeoNode JSON API", Url = "https://proxylist.geonode.com/api/proxy-list?limit=300&page=1&sort_by=lastChecked&sort_type=desc", DefaultProtocol = ProxyProtocol.Http, Format = SourceFormat.Json, Enabled = true }
    };

    public static List<ProxyEntry> ParseContent(string content, ProxyProtocol defaultProtocol, string sourceName, SourceFormat format = SourceFormat.Auto)
    {
        if (string.IsNullOrWhiteSpace(content))
            return new List<ProxyEntry>();

        var trimmed = content.TrimStart();
        if (format == SourceFormat.Json || (format == SourceFormat.Auto && (trimmed.StartsWith("{") || trimmed.StartsWith("["))))
        {
            var jsonList = ParseJson(content, defaultProtocol, sourceName);
            if (jsonList.Count > 0) return jsonList;
        }

        if (format == SourceFormat.HtmlTable || (format == SourceFormat.Auto && trimmed.Contains("<td", StringComparison.OrdinalIgnoreCase)))
        {
            var htmlList = ParseHtmlTable(content, defaultProtocol, sourceName);
            if (htmlList.Count > 0) return htmlList;
        }

        return ParseText(content, defaultProtocol, sourceName);
    }

    public static List<ProxyEntry> ParseJson(string content, ProxyProtocol defaultProtocol, string sourceName)
    {
        var results = new Dictionary<string, ProxyEntry>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var doc = JsonDocument.Parse(content);
            ExtractFromJsonElement(doc.RootElement, defaultProtocol, sourceName, results);
        }
        catch { }
        return results.Values.ToList();
    }

    private static void ExtractFromJsonElement(
        JsonElement el, ProxyProtocol defaultProtocol, string sourceName, Dictionary<string, ProxyEntry> results)
    {
        if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
                ExtractFromJsonElement(item, defaultProtocol, sourceName, results);
        }
        else if (el.ValueKind == JsonValueKind.Object)
        {
            string? host = null;
            string? portStr = null;
            ProxyProtocol proto = defaultProtocol;

            foreach (var prop in el.EnumerateObject())
            {
                if (prop.Name.Equals("ip", StringComparison.OrdinalIgnoreCase) ||
                    prop.Name.Equals("host", StringComparison.OrdinalIgnoreCase) ||
                    prop.Name.Equals("proxy_address", StringComparison.OrdinalIgnoreCase))
                    host = prop.Value.ToString();
                else if (prop.Name.Equals("port", StringComparison.OrdinalIgnoreCase))
                    portStr = prop.Value.ToString();
                else if (prop.Name.Equals("protocols", StringComparison.OrdinalIgnoreCase) && prop.Value.ValueKind == JsonValueKind.Array)
                {
                    var first = prop.Value.EnumerateArray().FirstOrDefault().GetString();
                    if (Enum.TryParse<ProxyProtocol>(first, true, out var pr)) proto = pr;
                }
                else if ((prop.Name.Equals("protocol", StringComparison.OrdinalIgnoreCase) ||
                          prop.Name.Equals("type", StringComparison.OrdinalIgnoreCase)) &&
                         prop.Value.ValueKind == JsonValueKind.String)
                {
                    if (Enum.TryParse<ProxyProtocol>(prop.Value.GetString(), true, out var pr)) proto = pr;
                }
                else if (prop.Value.ValueKind == JsonValueKind.Array || prop.Value.ValueKind == JsonValueKind.Object)
                {
                    ExtractFromJsonElement(prop.Value, defaultProtocol, sourceName, results);
                }
            }

            if (!string.IsNullOrWhiteSpace(host) && !string.IsNullOrWhiteSpace(portStr))
            {
                if (TryBuildEntry(host, portStr, proto, null, null, sourceName, out var entry))
                    results.TryAdd(entry.Id, entry);
            }
        }
    }

    public static List<ProxyEntry> ParseHtmlTable(string content, ProxyProtocol defaultProtocol, string sourceName)
    {
        var results = new Dictionary<string, ProxyEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in HtmlTableIpPortRegex.Matches(content))
        {
            if (TryBuildEntry(m.Groups["host"].Value, m.Groups["port"].Value, defaultProtocol, null, null, sourceName, out var entry))
                results.TryAdd(entry.Id, entry);
        }
        foreach (var t in ParseText(content, defaultProtocol, sourceName))
            results.TryAdd(t.Id, t);
        return results.Values.ToList();
    }

    public static List<ProxyEntry> ParseText(string content, ProxyProtocol defaultProtocol, string sourceName)
    {
        var results = new Dictionary<string, ProxyEntry>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(content))
            return new List<ProxyEntry>();

        foreach (Match m in UriProxyRegex.Matches(content))
        {
            var protoStr = m.Groups["proto"].Value.ToLowerInvariant();
            var proto = protoStr switch
            {
                "https" => ProxyProtocol.Https,
                "socks4" or "socks4a" => ProxyProtocol.Socks4,
                "socks5" or "socks5h" => ProxyProtocol.Socks5,
                _ => ProxyProtocol.Http
            };

            if (TryBuildEntry(m.Groups["host"].Value, m.Groups["port"].Value, proto,
                    m.Groups["user"].Value, m.Groups["pass"].Value, sourceName, out var entry))
            {
                results[entry.Id] = entry;
            }
        }

        foreach (Match m in HostPortRegex.Matches(content))
        {
            if (TryBuildEntry(m.Groups["host"].Value, m.Groups["port"].Value, defaultProtocol,
                    null, null, sourceName, out var entry))
            {
                results.TryAdd(entry.Id, entry);
            }
        }

        return results.Values.ToList();
    }

    public static bool TryParseSingle(string input, ProxyProtocol defaultProtocol, string sourceName, out ProxyEntry entry)
    {
        entry = null!;
        if (string.IsNullOrWhiteSpace(input)) return false;
        var parsed = ParseText(input.Trim(), defaultProtocol, sourceName);
        if (parsed.Count == 0) return false;
        entry = parsed[0];
        return true;
    }

    public static async Task<List<ProxyEntry>> FetchFromSourcesAsync(
        IEnumerable<ProxySourceConfig> sources,
        CancellationToken ct = default)
    {
        var all = new Dictionary<string, ProxyEntry>(StringComparer.OrdinalIgnoreCase);
        var enabled = sources.Where(s => s.Enabled && !string.IsNullOrWhiteSpace(s.Url)).ToList();

        var tasks = enabled.Select(async src =>
        {
            try
            {
                var text = await Http.GetStringAsync(src.Url, ct);
                var found = ParseContent(text, src.DefaultProtocol, src.Name, src.Format);
                src.LastFetchedUtc = DateTime.UtcNow;
                src.LastFoundCount = found.Count;
                return found;
            }
            catch
            {
                src.LastFetchedUtc = DateTime.UtcNow;
                src.LastFoundCount = 0;
                return new List<ProxyEntry>();
            }
        });

        var batches = await Task.WhenAll(tasks);
        foreach (var batch in batches)
        {
            foreach (var p in batch)
                all.TryAdd(p.Id, p);
        }

        return all.Values.ToList();
    }

    private static bool TryBuildEntry(
        string host,
        string portStr,
        ProxyProtocol proto,
        string? user,
        string? pass,
        string sourceName,
        out ProxyEntry entry)
    {
        entry = null!;
        host = host.Trim();
        if (!int.TryParse(portStr, out int port) || port < 1 || port > 65535)
            return false;

        if (IPAddress.TryParse(host, out var ip) && IsPrivateOrBogon(ip) && !sourceName.StartsWith("local-", StringComparison.OrdinalIgnoreCase) && !sourceName.StartsWith("cidr-", StringComparison.OrdinalIgnoreCase))
            return false;

        entry = new ProxyEntry
        {
            Host = host,
            Port = port,
            Protocol = proto,
            Username = string.IsNullOrWhiteSpace(user) ? null : user.Trim(),
            Password = string.IsNullOrWhiteSpace(pass) ? null : pass.Trim(),
            Source = sourceName,
            AddedUtc = DateTime.UtcNow
        };
        return true;
    }

    /// <summary>
    /// Scans a CIDR / IP range (up to /22 = 1024 hosts) for open proxy ports.
    /// </summary>
    public static async Task<List<ProxyEntry>> ScanCidrAsync(
        string cidr,
        int[] ports,
        int timeoutMs = 600,
        int concurrency = 120,
        CancellationToken ct = default)
    {
        var hosts = ExpandCidr(cidr, maxHosts: 1024);
        var targets = new List<(string Host, int Port)>();
        foreach (var h in hosts)
            foreach (var p in ports)
                targets.Add((h, p));

        var found = new System.Collections.Concurrent.ConcurrentBag<ProxyEntry>();
        using var sem = new SemaphoreSlim(Math.Clamp(concurrency, 10, 300));
        var tasks = targets.Select(async t =>
        {
            await sem.WaitAsync(ct);
            try
            {
                using var tcp = new TcpClient();
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(timeoutMs);
                await tcp.ConnectAsync(t.Host, t.Port, cts.Token);
                var proto = (t.Port == 1080 || t.Port == 9050 || t.Port == 9150) ? ProxyProtocol.Socks5 : ProxyProtocol.Http;
                found.Add(new ProxyEntry
                {
                    Host = t.Host,
                    Port = t.Port,
                    Protocol = proto,
                    Source = $"cidr-{cidr}",
                    AddedUtc = DateTime.UtcNow
                });
            }
            catch { }
            finally { sem.Release(); }
        });

        await Task.WhenAll(tasks);
        return found.ToList();
    }

    /// <summary>
    /// Detects local Tor / SSH / VPN SOCKS & HTTP tunnels running on loopback ports.
    /// </summary>
    public static async Task<List<ProxyEntry>> DiscoverLocalTunnelsAsync(CancellationToken ct = default)
    {
        var candidates = new (int Port, ProxyProtocol Proto, string Name)[]
        {
            (9050, ProxyProtocol.Socks5, "local-tor"),
            (9150, ProxyProtocol.Socks5, "local-tor-browser"),
            (10808, ProxyProtocol.Socks5, "local-v2ray-socks"),
            (10809, ProxyProtocol.Http, "local-v2ray-http"),
            (7890, ProxyProtocol.Http, "local-clash")
        };

        var found = new List<ProxyEntry>();
        foreach (var c in candidates)
        {
            try
            {
                using var tcp = new TcpClient();
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(350);
                await tcp.ConnectAsync("127.0.0.1", c.Port, cts.Token);
                found.Add(new ProxyEntry
                {
                    Host = "127.0.0.1",
                    Port = c.Port,
                    Protocol = c.Proto,
                    Source = c.Name,
                    Pinned = true,
                    IsAlive = true,
                    LatencyMs = 5,
                    Score = 99,
                    Anonymity = AnonymityLevel.Elite,
                    Country = "Local Tunnel",
                    CountryCode = "LO",
                    AddedUtc = DateTime.UtcNow,
                    LastCheckedUtc = DateTime.UtcNow
                });
            }
            catch { }
        }
        return found;
    }

    private static List<string> ExpandCidr(string cidr, int maxHosts)
    {
        var list = new List<string>();
        var parts = cidr.Trim().Split('/');
        if (!IPAddress.TryParse(parts[0], out var baseIp) || baseIp.AddressFamily != AddressFamily.InterNetwork)
            return list;

        int prefix = parts.Length > 1 && int.TryParse(parts[1], out int p) ? Math.Clamp(p, 22, 32) : 32;
        uint ipInt = BitConverter.ToUInt32(baseIp.GetAddressBytes().Reverse().ToArray(), 0);
        uint mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
        uint network = ipInt & mask;
        uint count = (uint)(1UL << (32 - prefix));
        uint limit = (uint)Math.Min(count, maxHosts);

        for (uint i = 0; i < limit; i++)
        {
            uint cur = network + i;
            if (count > 2 && (i == 0 || i == count - 1)) continue;
            var bytes = BitConverter.GetBytes(cur).Reverse().ToArray();
            list.Add(new IPAddress(bytes).ToString());
        }
        return list;
    }

    private static bool IsPrivateOrBogon(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        var b = ip.GetAddressBytes();
        if (b.Length != 4) return false;
        if (b[0] == 0 || b[0] == 10 || b[0] == 127) return true;
        if (b[0] == 169 && b[1] == 254) return true;
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
        if (b[0] == 192 && b[1] == 168) return true;
        if (b[0] >= 224) return true;
        return false;
    }
}
