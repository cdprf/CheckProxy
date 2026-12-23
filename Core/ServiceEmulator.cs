using System.Net;
using System.Text;
using System.Text.Json;

namespace CheckProxy.Core;

public class MockEndpointRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "Custom Mock";
    public string HostPattern { get; set; } = "*";
    public string PathPattern { get; set; } = "/mock";
    public int StatusCode { get; set; } = 200;
    public string ContentType { get; set; } = "application/json";
    public string Body { get; set; } = "{\"ok\":true}";
    public int DelayMs { get; set; } = 0;
    public bool Enabled { get; set; } = true;
}

public class EmulationConfig
{
    public bool InterceptInRouter { get; set; } = false;
    public bool EmulateHttpBin { get; set; } = true;
    public bool EmulateIpify { get; set; } = true;
    public bool EmulateIpApi { get; set; } = true;
    public bool EmulateOpenAi { get; set; } = false;
    public bool EmulateProxyProviders { get; set; } = true;
    public List<MockEndpointRule> CustomMocks { get; set; } = new();
}

public record EmulatedHttpResponse(int StatusCode, string ContentType, string Body);

public static class ServiceEmulator
{
    public static EmulatedHttpResponse? TryMatch(
        EmulationConfig cfg,
        string host,
        string pathAndQuery,
        string clientIp,
        Dictionary<string, string> requestHeaders,
        ProxyPool? pool = null,
        object? routerStats = null)
    {
        var path = pathAndQuery.Split('?')[0];

        // 0. Commercial Proxy Rental Provider API Emulation (Webshare, Proxy6, Smartproxy/Oxylabs, Usage)
        if (cfg.EmulateProxyProviders && pool != null)
        {
            // Webshare API v2: /emulate/webshare/api/v2/proxy/list/ or proxy.webshare.io
            if (host.Contains("webshare.io", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith("/emulate/webshare", StringComparison.OrdinalIgnoreCase))
            {
                var alive = pool.GetAlive().Take(100).ToList();
                var results = alive.Select((p, i) => new
                {
                    id = p.Id,
                    username = p.Username ?? $"user-country-{(string.IsNullOrEmpty(p.CountryCode) ? "us" : p.CountryCode.ToLowerInvariant())}",
                    password = p.Password ?? "checkproxy",
                    proxy_address = p.Host,
                    port = p.Port,
                    valid = p.IsAlive,
                    last_verification = (p.LastCheckedUtc ?? DateTime.UtcNow).ToString("O"),
                    country_code = p.CountryCode,
                    city_name = p.Country,
                    created_at = p.AddedUtc.ToString("O")
                }).ToList();

                return new EmulatedHttpResponse(200, "application/json",
                    JsonSerializer.Serialize(new { count = results.Count, next = (string?)null, previous = (string?)null, results },
                        new JsonSerializerOptions { WriteIndented = true }));
            }

            // Proxy6.net API: /emulate/proxy6/api/getproxy or proxy6.net
            if (host.Contains("proxy6.net", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith("/emulate/proxy6", StringComparison.OrdinalIgnoreCase))
            {
                var alive = pool.GetAlive().Take(100).ToList();
                var dict = new Dictionary<string, object>();
                for (int i = 0; i < alive.Count; i++)
                {
                    var p = alive[i];
                    dict[(i + 1).ToString()] = new
                    {
                        id = (i + 1).ToString(),
                        ip = p.Host,
                        host = p.Host,
                        port = p.Port.ToString(),
                        user = p.Username ?? "checkproxy",
                        pass = p.Password ?? "checkproxy",
                        type = p.Protocol == ProxyProtocol.Socks5 ? "socks" : "http",
                        country = p.CountryCode,
                        date = p.AddedUtc.ToString("yyyy-MM-dd HH:mm:ss"),
                        active = p.IsAlive ? "1" : "0"
                    };
                }

                return new EmulatedHttpResponse(200, "application/json",
                    JsonSerializer.Serialize(new { status = "yes", user_id = "1001", balance = "99.90", currency = "USD", list_count = alive.Count, list = dict },
                        new JsonSerializerOptions { WriteIndented = true }));
            }

            // Smartproxy / Oxylabs / BrightData Gateway & Endpoints API
            if (host.Contains("smartproxy.com", StringComparison.OrdinalIgnoreCase) ||
                host.Contains("oxylabs.io", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith("/emulate/smartproxy", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith("/emulate/provider", StringComparison.OrdinalIgnoreCase))
            {
                var alive = pool.GetAlive();
                var countries = alive.Where(p => !string.IsNullOrWhiteSpace(p.CountryCode))
                    .GroupBy(p => p.CountryCode.ToUpperInvariant())
                    .ToDictionary(g => g.Key, g => g.Count());

                return new EmulatedHttpResponse(200, "application/json",
                    JsonSerializer.Serialize(new
                    {
                        provider = "CheckProxy Commercial Gateway Emulator",
                        gateways = new
                        {
                            http = $"127.0.0.1:{pool.Router.HttpPort}",
                            socks5 = $"127.0.0.1:{pool.Router.SocksPort}"
                        },
                        auth_syntax = new[]
                        {
                            "user-country-us",
                            "user-country-de-session-myid123",
                            "user-country-us-proto-socks5-session-s1"
                        },
                        pool_alive = alive.Count,
                        countries,
                        router_stats = routerStats
                    }, new JsonSerializerOptions { WriteIndented = true }));
            }
        }

        // 1. Custom Mock Rules first
        foreach (var mock in cfg.CustomMocks.Where(m => m.Enabled))
        {
            if (WildcardMatch(host, mock.HostPattern) && WildcardMatch(path, mock.PathPattern))
            {
                return new EmulatedHttpResponse(mock.StatusCode, mock.ContentType, mock.Body);
            }
        }

        // 2. httpbin.org emulation
        if (cfg.EmulateHttpBin && (host.Contains("httpbin.org", StringComparison.OrdinalIgnoreCase) || path.StartsWith("/emulate/httpbin", StringComparison.OrdinalIgnoreCase)))
        {
            var sub = path.StartsWith("/emulate/httpbin", StringComparison.OrdinalIgnoreCase)
                ? path["/emulate/httpbin".Length..]
                : path;
            if (string.IsNullOrEmpty(sub)) sub = "/headers";

            if (sub.Equals("/ip", StringComparison.OrdinalIgnoreCase))
            {
                return new EmulatedHttpResponse(200, "application/json",
                    JsonSerializer.Serialize(new { origin = clientIp }, new JsonSerializerOptions { WriteIndented = true }));
            }

            if (sub.Equals("/user-agent", StringComparison.OrdinalIgnoreCase))
            {
                requestHeaders.TryGetValue("User-Agent", out var ua);
                return new EmulatedHttpResponse(200, "application/json",
                    JsonSerializer.Serialize(new Dictionary<string, string> { ["user-agent"] = ua ?? "CheckProxy/2.3" }, new JsonSerializerOptions { WriteIndented = true }));
            }

            if (sub.StartsWith("/status/", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(sub["/status/".Length..].Trim('/'), out int code) && code >= 100 && code <= 599)
            {
                return new EmulatedHttpResponse(code, "text/plain", $"Emulated HTTP {code}");
            }

            // Default /headers or /anything
            return new EmulatedHttpResponse(200, "application/json",
                JsonSerializer.Serialize(new { origin = clientIp, headers = requestHeaders, emulatedBy = "CheckProxy-httpbin" },
                    new JsonSerializerOptions { WriteIndented = true }));
        }

        // 3. ipify / icanhazip / ifconfig.me emulation
        if (cfg.EmulateIpify &&
            (host.Contains("ipify.org", StringComparison.OrdinalIgnoreCase) ||
             host.Contains("icanhazip.com", StringComparison.OrdinalIgnoreCase) ||
             host.Contains("ifconfig.me", StringComparison.OrdinalIgnoreCase) ||
             path.StartsWith("/emulate/ipify", StringComparison.OrdinalIgnoreCase)))
        {
            if (pathAndQuery.Contains("format=json", StringComparison.OrdinalIgnoreCase))
                return new EmulatedHttpResponse(200, "application/json", JsonSerializer.Serialize(new { ip = clientIp }));
            return new EmulatedHttpResponse(200, "text/plain", clientIp);
        }

        // 4. ip-api.com GeoIP emulation
        if (cfg.EmulateIpApi && (host.Contains("ip-api.com", StringComparison.OrdinalIgnoreCase) || path.StartsWith("/emulate/ip-api", StringComparison.OrdinalIgnoreCase)))
        {
            var queryIp = path.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault();
            if (!IPAddress.TryParse(queryIp, out _)) queryIp = clientIp;

            return new EmulatedHttpResponse(200, "application/json",
                JsonSerializer.Serialize(new
                {
                    status = "success",
                    country = "Emulated Country",
                    countryCode = "EM",
                    regionName = "Local Sandbox",
                    city = "Virtual",
                    @as = "AS64512 CheckProxy Emulated ASN",
                    query = queryIp
                }, new JsonSerializerOptions { WriteIndented = true }));
        }

        // 5. OpenAI-compatible mock (/v1/models, /emulate/openai/v1/models)
        if (cfg.EmulateOpenAi && (host.Contains("api.openai.com", StringComparison.OrdinalIgnoreCase) || path.StartsWith("/emulate/openai", StringComparison.OrdinalIgnoreCase)))
        {
            return new EmulatedHttpResponse(200, "application/json",
                JsonSerializer.Serialize(new
                {
                    @object = "list",
                    data = new[]
                    {
                        new { id = "gpt-4o-mini-emulated", @object = "model", owned_by = "checkproxy-emulator" },
                        new { id = "gpt-4o-emulated", @object = "model", owned_by = "checkproxy-emulator" }
                    }
                }, new JsonSerializerOptions { WriteIndented = true }));
        }

        return null;
    }

    public static byte[] BuildRawHttpResponse(EmulatedHttpResponse resp)
    {
        var bodyBytes = Encoding.UTF8.GetBytes(resp.Body ?? "");
        var header = $"HTTP/1.1 {resp.StatusCode} OK\r\n" +
                     $"Content-Type: {resp.ContentType}; charset=utf-8\r\n" +
                     $"Content-Length: {bodyBytes.Length}\r\n" +
                     $"X-CheckProxy-Emulated: true\r\n" +
                     $"Connection: close\r\n\r\n";
        var headerBytes = Encoding.ASCII.GetBytes(header);
        var full = new byte[headerBytes.Length + bodyBytes.Length];
        Buffer.BlockCopy(headerBytes, 0, full, 0, headerBytes.Length);
        Buffer.BlockCopy(bodyBytes, 0, full, headerBytes.Length, bodyBytes.Length);
        return full;
    }

    private static bool WildcardMatch(string input, string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern) || pattern == "*") return true;
        var regex = "^" + System.Text.RegularExpressions.Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
        return System.Text.RegularExpressions.Regex.IsMatch(input ?? "", regex, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    }
}
