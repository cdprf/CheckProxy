using System.Net;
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
        new ProxySourceConfig { Name = "Sunny9577 HTTP", Url = "https://sunny9577.github.io/proxy-scraper/generated/http_proxies.txt", DefaultProtocol = ProxyProtocol.Http, Enabled = true }
    };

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
                var found = ParseText(text, src.DefaultProtocol, src.Name);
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

        if (IPAddress.TryParse(host, out var ip) && IsPrivateOrBogon(ip))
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
