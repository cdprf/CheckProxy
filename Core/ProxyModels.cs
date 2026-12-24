using System.Text.Json.Serialization;

namespace CheckProxy.Core;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ProxyProtocol
{
    Http,
    Https,
    Socks4,
    Socks5
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AnonymityLevel
{
    Unknown,
    Transparent,
    Anonymous,
    Elite
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RotationStrategy
{
    BestScore,
    LeastLatency,
    RoundRobin,
    RandomWeighted,
    StickyDomain
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum PoolTier
{
    Discovered,
    Working,
    Trash
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ProxyIpType
{
    Unknown,
    Residential,
    Datacenter,
    Mobile
}

public class ProxyEntry
{
    public string Id => $"{Protocol.ToString().ToLowerInvariant()}://{Host}:{Port}";
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; }
    public ProxyProtocol Protocol { get; set; } = ProxyProtocol.Http;
    public string? Username { get; set; }
    public string? Password { get; set; }

    public AnonymityLevel Anonymity { get; set; } = AnonymityLevel.Unknown;
    public string Country { get; set; } = string.Empty;
    public string CountryCode { get; set; } = string.Empty;
    public string Asn { get; set; } = string.Empty;
    public string Isp { get; set; } = string.Empty;
    public ProxyIpType IpType { get; set; } = ProxyIpType.Unknown;
    public string OutgoingIp { get; set; } = string.Empty;

    public bool IsAlive { get; set; }
    public int LatencyMs { get; set; }
    public int MinLatencyMs { get; set; }
    public int MaxLatencyMs { get; set; }
    public double BandwidthKbps { get; set; }
    public long TotalBytesTransferred { get; set; }
    public DateTime? LastSuccessUtc { get; set; }
    public double UptimePercent => (SuccessCount + FailCount) == 0 ? 0 : Math.Round(SuccessCount * 100.0 / (SuccessCount + FailCount), 1);
    public bool? TlsVerified { get; set; }
    public bool SupportsUdp { get; set; }
    public List<string> Tags { get; set; } = new();
    public double Score { get; set; }
    public int SuccessCount { get; set; }
    public int FailCount { get; set; }
    public int ConsecutiveFails { get; set; }
    public bool IsQuarantined { get; set; }
    public DateTime? QuarantinedAtUtc { get; set; }
    public PoolTier Tier { get; set; } = PoolTier.Discovered;
    public DateTime? TrashedAtUtc { get; set; }
    public bool IsBlacklisted { get; set; }
    public bool Pinned { get; set; }
    public bool EverWorked { get; set; }
    public string Source { get; set; } = "manual";
    public string AdditionalHeaders { get; set; } = string.Empty;
    public string LastError { get; set; } = string.Empty;
    public DateTime AddedUtc { get; set; } = DateTime.UtcNow;
    public DateTime? LastCheckedUtc { get; set; }

    public string Address => $"{Host}:{Port}";
    public string UriString => string.IsNullOrWhiteSpace(Username)
        ? $"{Protocol.ToString().ToLowerInvariant()}://{Host}:{Port}"
        : $"{Protocol.ToString().ToLowerInvariant()}://{Username}:{Password}@{Host}:{Port}";

    public void RecalculateScore()
    {
        if (!IsAlive || IsQuarantined)
        {
            Score = 0;
            return;
        }

        double latencyPart = LatencyMs <= 0 ? 15 : Math.Max(0, 45.0 - (LatencyMs / 100.0));
        int total = SuccessCount + FailCount;
        double reliabilityPart = total == 0 ? 25.0 : (SuccessCount / (double)total) * 35.0;
        double anonPart = Anonymity switch
        {
            AnonymityLevel.Elite => 20.0,
            AnonymityLevel.Anonymous => 12.0,
            AnonymityLevel.Transparent => 4.0,
            _ => 5.0
        };

        Score = Math.Round(Math.Clamp(latencyPart + reliabilityPart + anonPart, 1, 100), 1);
    }
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum SourceFormat
{
    Auto,
    Text,
    Json,
    HtmlTable
}

public class PortAllTimeStat
{
    public int Port { get; set; }
    public long TotalSeen { get; set; }
    public long WorkingSeen { get; set; }
    public long LatencySumMs { get; set; }
    public long LatencySamples { get; set; }
    public double ScoreSum { get; set; }
    public long ScoreSamples { get; set; }
}

public class ProxySourceConfig
{
    public string Name { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public ProxyProtocol DefaultProtocol { get; set; } = ProxyProtocol.Http;
    public SourceFormat Format { get; set; } = SourceFormat.Auto;
    public bool Enabled { get; set; } = true;
    public DateTime? LastFetchedUtc { get; set; }
    public DateTime? LastTestedUtc { get; set; }
    public int LastFoundCount { get; set; }
    public int AliveCount { get; set; }
    public double YieldPercent => LastFoundCount > 0 ? Math.Round((AliveCount / (double)LastFoundCount) * 100.0, 1) : 0;
}

public class RoutingRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string DomainPattern { get; set; } = "*";
    public string? CountryCode { get; set; }
    public ProxyProtocol? Protocol { get; set; }
    public AnonymityLevel MinAnonymity { get; set; } = AnonymityLevel.Unknown;
    public ProxyIpType? RequiredIpType { get; set; }
    public string? RequiredTag { get; set; }
    public bool Direct { get; set; }
    public bool Enabled { get; set; } = true;
}

public class RouterConfig
{
    public bool Enabled { get; set; } = true;
    public int HttpPort { get; set; } = 8888;
    public int SocksPort { get; set; } = 1080;
    public bool AllowLan { get; set; } = false;
    public RotationStrategy Strategy { get; set; } = RotationStrategy.BestScore;
    public int StickySeconds { get; set; } = 120;
    public int MaxRetries { get; set; } = 3;
    public bool RequireAuth { get; set; } = false;
    public string AuthUsername { get; set; } = string.Empty;
    public string AuthPassword { get; set; } = string.Empty;
    public int MaxConcurrentConnections { get; set; } = 0;
    public bool EnableChaining { get; set; } = false;
    public string ChainProxyUri { get; set; } = string.Empty;
    public bool FallbackToDirectOnEmpty { get; set; } = false;
    public List<string> BlockedDomains { get; set; } = new();
    public List<RoutingRule> Rules { get; set; } = new();
    public List<VirtualGatewayConfig> VirtualGateways { get; set; } = new();
}

public class VirtualGatewayConfig
{
    public int Port { get; set; }
    public string Name { get; set; } = "Gateway";
    public string? CountryCode { get; set; }
    public ProxyIpType? RequiredIpType { get; set; }
    public string? RequiredTag { get; set; }
    public bool Enabled { get; set; } = true;
}

public class TelemetryPoint
{
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public int WorkingCount { get; set; }
    public int DiscoveredCount { get; set; }
    public int TrashCount { get; set; }
    public int AvgLatencyMs { get; set; }
    public double SuccessRatePercent { get; set; }
}

public class RouterRequestLog
{
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string ClientProtocol { get; set; } = "HTTP";
    public string TargetHost { get; set; } = string.Empty;
    public string UpstreamProxy { get; set; } = "DIRECT";
    public bool Success { get; set; }
    public int LatencyMs { get; set; }
    public long BytesTransferred { get; set; }
    public string Error { get; set; } = string.Empty;
}

public class PoolSettings
{
    public int CheckConcurrency { get; set; } = 80;
    public int CheckTimeoutMs { get; set; } = 4500;
    public bool AutoFindEnabled { get; set; } = true;
    public bool AutoTestEnabled { get; set; } = true;
    public bool WorkingMonitorEnabled { get; set; } = true;
    public int AutoFindIntervalMinutes { get; set; } = 5;
    public int WorkingCheckIntervalMinutes { get; set; } = 5;
    public int WorkingCheckConcurrency { get; set; } = 30;
    public int DiscoveredCheckIntervalMinutes { get; set; } = 120;
    public int DiscoveredCheckConcurrency { get; set; } = 80;
    public int TrashAfterFails { get; set; } = 5;
    public int HealthCheckIntervalMinutes { get; set; } = 10;
    public int QuarantineAfterFails { get; set; } = 3;
    public int QuarantineRecoverMinutes { get; set; } = 30;
    public int DeadRetentionHours { get; set; } = 24;
    public string WebApiKey { get; set; } = string.Empty;
    public List<ApiKeyEntry> ApiKeys { get; set; } = new();
    public List<SyncPublisherConfig> Publishers { get; set; } = new();
    public string WebhookUrl { get; set; } = string.Empty;
    public int MaxAllowedLatencyMs { get; set; } = 0;
    public bool ExcludeTlsMitm { get; set; } = false;
    public bool RequireCfOkInRouter { get; set; } = false;
    public bool RequireGoogleOkInRouter { get; set; } = false;
    public bool ExcludeBlacklistedInRouter { get; set; } = true;
    public bool RequireHttpsVerify { get; set; } = false;
    public double MinProxyScoreInRouter { get; set; } = 0;
    public double MaxProxyScoreInRouter { get; set; } = 0;
    public int ScheduledExportMinutes { get; set; } = 0;
    public string ScheduledExportPath { get; set; } = "data/exports/working.txt";
    public string TestUrl { get; set; } = "http://httpbin.org/headers";
}

public class ApiKeyEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "API Key";
    public string Key { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public DateTime? LastUsedUtc { get; set; }
    public long RequestCount { get; set; }
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum PublisherType
{
    Ftp,
    SshSftp,
    NetworkSmb,
    EmailSmtp,
    WebPost,
    MySql
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum PublishFilterLevel
{
    AllWorking,
    CleanStandard,
    StrictHighTrust,
    Custom
}

public class SyncPublisherConfig
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "Sync Target";
    public PublisherType Type { get; set; } = PublisherType.WebPost;
    public bool Enabled { get; set; } = true;
    public int IntervalMinutes { get; set; } = 15;
    public string ExportFormat { get; set; } = "uri";
    public PublishFilterLevel FilterLevel { get; set; } = PublishFilterLevel.CleanStandard;
    public bool ExcludeMitm { get; set; } = true;
    public bool ExcludeBlacklisted { get; set; } = true;
    public double MinScore { get; set; } = 0;
    public string Host { get; set; } = string.Empty;
    public int Port { get; set; }
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string RemotePath { get; set; } = string.Empty;
    public string ExtraParam { get; set; } = string.Empty;
    public bool UseSsl { get; set; } = true;
    public DateTime? LastRunUtc { get; set; }
    public string LastStatus { get; set; } = "Never run";
}
