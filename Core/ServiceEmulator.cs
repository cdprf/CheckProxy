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
        Dictionary<string, string> requestHeaders)
    {
        var path = pathAndQuery.Split('?')[0];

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
