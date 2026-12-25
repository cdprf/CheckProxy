using System.Reflection;
using System.Text;
using System.Text.Json;
using CheckProxy.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace CheckProxy.Web;

public class WebServerHost
{
    private readonly ProxyPool _pool;
    private readonly ProxyCheckerService _checker;
    private readonly ProxyRouter _router;
    private WebApplication? _app;
    private int _isCheckingBatch;

    public bool IsChecking => Volatile.Read(ref _isCheckingBatch) == 1;
    public int CheckedCount { get; private set; }
    public int CheckTotal { get; private set; }

    public WebServerHost(ProxyPool pool, ProxyCheckerService checker, ProxyRouter router)
    {
        _pool = pool;
        _checker = checker;
        _router = router;
    }

    public async Task StartAsync(int port, bool allowLan, CancellationToken ct)
    {
        var builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        var hostIp = allowLan ? "0.0.0.0" : "127.0.0.1";
        builder.WebHost.UseUrls($"http://{hostIp}:{port}");

        _app = builder.Build();

        // Optional Web API Key middleware (supports legacy WebApiKey + multi-key ApiKeys)
        _app.Use(async (ctx, next) =>
        {
            var legacyKey = _pool.Settings.WebApiKey;
            var activeKeys = _pool.Settings.ApiKeys.Where(k => k.Enabled && !string.IsNullOrWhiteSpace(k.Key)).ToList();
            bool authRequired = !string.IsNullOrWhiteSpace(legacyKey) || activeKeys.Count > 0;

            if (authRequired && ctx.Request.Path.StartsWithSegments("/api"))
            {
                var headerKey = ctx.Request.Headers["X-Api-Key"].FirstOrDefault();
                var bearer = ctx.Request.Headers["Authorization"].FirstOrDefault();
                var queryKey = ctx.Request.Query["apiKey"].FirstOrDefault();
                var provided = !string.IsNullOrWhiteSpace(headerKey) ? headerKey.Trim()
                    : (!string.IsNullOrWhiteSpace(queryKey) ? queryKey.Trim()
                    : (bearer != null && bearer.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? bearer[7..].Trim() : null));

                bool ok = false;
                if (!string.IsNullOrWhiteSpace(provided))
                {
                    if (!string.IsNullOrWhiteSpace(legacyKey) && string.Equals(provided, legacyKey, StringComparison.Ordinal))
                    {
                        ok = true;
                    }
                    else
                    {
                        var matched = activeKeys.FirstOrDefault(k => string.Equals(k.Key, provided, StringComparison.Ordinal));
                        if (matched != null)
                        {
                            ok = true;
                            matched.LastUsedUtc = DateTime.UtcNow;
                            matched.RequestCount++;
                        }
                    }
                }

                if (!ok)
                {
                    ctx.Response.StatusCode = 401;
                    await ctx.Response.WriteAsync("Unauthorized: invalid or missing X-Api-Key");
                    return;
                }
            }
            await next();
        });

        // Embedded index.html
        _app.MapGet("/", async ctx =>
        {
            ctx.Response.Headers["Cache-Control"] = "no-store, no-cache, must-revalidate";
            ctx.Response.ContentType = "text/html; charset=utf-8";
            await ctx.Response.WriteAsync(LoadEmbeddedIndexHtml(), ct);
        });

        // Embedded static assets (infographics, icons)
        _app.MapGet("/assets/{name}", (string name, HttpContext ctx) =>
        {
            if (string.IsNullOrWhiteSpace(name) || name.Contains("..") || name.Contains('/') || name.Contains('\\'))
                return Results.BadRequest();

            var asm = Assembly.GetExecutingAssembly();
            var resName = asm.GetManifestResourceNames()
                .FirstOrDefault(n => n.EndsWith(".assets." + name, StringComparison.OrdinalIgnoreCase)
                                  || n.EndsWith("." + name, StringComparison.OrdinalIgnoreCase));
            if (resName == null) return Results.NotFound();

            var ext = Path.GetExtension(name).ToLowerInvariant();
            var contentType = ext switch
            {
                ".jpg" or ".jpeg" => "image/jpeg",
                ".png" => "image/png",
                ".svg" => "image/svg+xml",
                _ => "application/octet-stream"
            };

            ctx.Response.Headers["Cache-Control"] = "public, max-age=86400";
            var stream = asm.GetManifestResourceStream(resName);
            return stream == null ? Results.NotFound() : Results.Stream(stream, contentType);
        });

        // Summary & stats
        _app.MapGet("/api/summary", async () =>
        {
            var snap = _pool.GetSummarySnapshot();
            bool activeCheck = IsChecking || _pool.BgIsRunning;
            var localIps = GetLocalLanIps();
            var publicIp = await ProxyCheckerService.GetLocalPublicIpAsync(ct) ?? "";
            return Results.Ok(new
            {
                Total = snap.Total,
                Alive = snap.Working,
                Working = snap.Working,
                Discovered = snap.Discovered,
                Unchecked = snap.Unchecked,
                Trash = snap.Trash,
                Quarantined = snap.Quarantined,
                AvgLatencyMs = snap.AvgLatencyMs,
                LocalIps = localIps,
                PublicIp = publicIp,
                IpTypes = new
                {
                    Mobile = snap.Mobile,
                    Residential = snap.Residential,
                    Datacenter = snap.Datacenter,
                    Unknown = snap.Unknown
                },
                TotalBytesTransferred = snap.TotalBytesTransferred,
                Countries = snap.Countries,
                IsChecking = activeCheck,
                Activity = IsChecking ? "Manual Batch" : _pool.BgActivity,
                CheckedCount = IsChecking ? CheckedCount : _pool.BgDone,
                CheckTotal = IsChecking ? CheckTotal : _pool.BgTotal,
                CheckThreads = IsChecking ? _pool.Settings.CheckConcurrency : _pool.BgConcurrency,
                Router = _router.GetStats(),
                Settings = _pool.Settings
            });
        });

        _app.MapPost("/api/settings", async (HttpRequest req) =>
        {
            using var doc = await JsonDocument.ParseAsync(req.Body);
            var root = doc.RootElement;
            if (root.TryGetProperty("checkConcurrency", out var p1)) _pool.Settings.CheckConcurrency = Math.Clamp(p1.GetInt32(), 5, 300);
            if (root.TryGetProperty("checkTimeoutMs", out var p2)) _pool.Settings.CheckTimeoutMs = Math.Clamp(p2.GetInt32(), 1000, 30000);
            if (root.TryGetProperty("autoFindEnabled", out var p3a)) _pool.Settings.AutoFindEnabled = p3a.GetBoolean();
            if (root.TryGetProperty("autoTestEnabled", out var p3a2)) _pool.Settings.AutoTestEnabled = p3a2.GetBoolean();
            if (root.TryGetProperty("workingMonitorEnabled", out var p3a3)) _pool.Settings.WorkingMonitorEnabled = p3a3.GetBoolean();
            if (root.TryGetProperty("autoFindIntervalMinutes", out var p3)) _pool.Settings.AutoFindIntervalMinutes = Math.Clamp(p3.GetInt32(), 0, 1440);
            if (root.TryGetProperty("workingCheckIntervalMinutes", out var p3b)) _pool.Settings.WorkingCheckIntervalMinutes = Math.Clamp(p3b.GetInt32(), 1, 1440);
            if (root.TryGetProperty("workingCheckConcurrency", out var p3b2)) _pool.Settings.WorkingCheckConcurrency = Math.Clamp(p3b2.GetInt32(), 1, 300);
            if (root.TryGetProperty("discoveredCheckIntervalMinutes", out var p3c)) _pool.Settings.DiscoveredCheckIntervalMinutes = Math.Clamp(p3c.GetInt32(), 5, 10080);
            if (root.TryGetProperty("discoveredCheckConcurrency", out var p3c2)) _pool.Settings.DiscoveredCheckConcurrency = Math.Clamp(p3c2.GetInt32(), 1, 300);
            if (root.TryGetProperty("trashAfterFails", out var p3d)) _pool.Settings.TrashAfterFails = Math.Clamp(p3d.GetInt32(), 1, 50);
            if (root.TryGetProperty("healthCheckIntervalMinutes", out var p4)) _pool.Settings.HealthCheckIntervalMinutes = Math.Clamp(p4.GetInt32(), 1, 1440);
            if (root.TryGetProperty("quarantineAfterFails", out var p5)) _pool.Settings.QuarantineAfterFails = Math.Clamp(p5.GetInt32(), 1, 20);
            if (root.TryGetProperty("quarantineRecoverMinutes", out var p5b)) _pool.Settings.QuarantineRecoverMinutes = Math.Clamp(p5b.GetInt32(), 1, 1440);
            if (root.TryGetProperty("deadRetentionHours", out var p5c)) _pool.Settings.DeadRetentionHours = Math.Clamp(p5c.GetInt32(), 0, 720);
            if (root.TryGetProperty("testUrl", out var p6) && !string.IsNullOrWhiteSpace(p6.GetString()))
                _pool.Settings.TestUrl = p6.GetString()!.Trim();

            if (root.TryGetProperty("maxRetries", out var p7)) _pool.Router.MaxRetries = Math.Clamp(p7.GetInt32(), 1, 10);
            if (root.TryGetProperty("stickySeconds", out var p8)) _pool.Router.StickySeconds = Math.Clamp(p8.GetInt32(), 10, 3600);
            if (root.TryGetProperty("allowLan", out var p9)) _pool.Router.AllowLan = p9.GetBoolean();
            if (root.TryGetProperty("webApiKey", out var p10)) _pool.Settings.WebApiKey = (p10.GetString() ?? "").Trim();
            if (root.TryGetProperty("webhookUrl", out var p10b)) _pool.Settings.WebhookUrl = (p10b.GetString() ?? "").Trim();
            if (root.TryGetProperty("maxAllowedLatencyMs", out var p10c)) _pool.Settings.MaxAllowedLatencyMs = Math.Clamp(p10c.GetInt32(), 0, 30000);
            if (root.TryGetProperty("excludeTlsMitm", out var p10d)) _pool.Settings.ExcludeTlsMitm = p10d.GetBoolean();
            if (root.TryGetProperty("requireCfOkInRouter", out var p10e)) _pool.Settings.RequireCfOkInRouter = p10e.GetBoolean();
            if (root.TryGetProperty("requireGoogleOkInRouter", out var p10e2)) _pool.Settings.RequireGoogleOkInRouter = p10e2.GetBoolean();
            if (root.TryGetProperty("excludeBlacklistedInRouter", out var p10e3)) _pool.Settings.ExcludeBlacklistedInRouter = p10e3.GetBoolean();
            if (root.TryGetProperty("requireHttpsVerify", out var p10e3b)) _pool.Settings.RequireHttpsVerify = p10e3b.GetBoolean();
            if (root.TryGetProperty("minProxyScoreInRouter", out var p10e4)) _pool.Settings.MinProxyScoreInRouter = Math.Clamp(p10e4.GetDouble(), 0, 100);
            if (root.TryGetProperty("maxProxyScoreInRouter", out var p10e5)) _pool.Settings.MaxProxyScoreInRouter = Math.Clamp(p10e5.GetDouble(), 0, 100);
            if (root.TryGetProperty("scheduledExportMinutes", out var p10f)) _pool.Settings.ScheduledExportMinutes = Math.Clamp(p10f.GetInt32(), 0, 1440);
            if (root.TryGetProperty("scheduledExportPath", out var p10g) && !string.IsNullOrWhiteSpace(p10g.GetString()))
                _pool.Settings.ScheduledExportPath = p10g.GetString()!.Trim();
            if (root.TryGetProperty("requireAuth", out var p11)) _pool.Router.RequireAuth = p11.GetBoolean();
            if (root.TryGetProperty("authUsername", out var p12)) _pool.Router.AuthUsername = (p12.GetString() ?? "").Trim();
            if (root.TryGetProperty("authPassword", out var p13)) _pool.Router.AuthPassword = p13.GetString() ?? "";
            if (root.TryGetProperty("maxConcurrentConnections", out var p14)) _pool.Router.MaxConcurrentConnections = Math.Clamp(p14.GetInt32(), 0, 10000);
            if (root.TryGetProperty("enableChaining", out var p15)) _pool.Router.EnableChaining = p15.GetBoolean();
            if (root.TryGetProperty("chainProxyUri", out var p16)) _pool.Router.ChainProxyUri = (p16.GetString() ?? "").Trim();
            if (root.TryGetProperty("fallbackToDirectOnEmpty", out var p17)) _pool.Router.FallbackToDirectOnEmpty = p17.GetBoolean();
            if (root.TryGetProperty("blockedDomains", out var p18))
            {
                if (p18.ValueKind == JsonValueKind.String)
                {
                    _pool.Router.BlockedDomains = (p18.GetString() ?? "")
                        .Split(new[] { ',', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .ToList();
                }
                else if (p18.ValueKind == JsonValueKind.Array)
                {
                    _pool.Router.BlockedDomains = p18.EnumerateArray()
                        .Select(x => x.GetString()?.Trim() ?? "")
                        .Where(x => !string.IsNullOrEmpty(x))
                        .ToList();
                }
            }

            _pool.Save();
            return Results.Ok(new { Settings = _pool.Settings, Router = _pool.Router });
        });

        _app.MapPost("/api/settings/toggle", (string key) =>
        {
            if (key.Equals("autoFind", StringComparison.OrdinalIgnoreCase))
                _pool.Settings.AutoFindEnabled = !_pool.Settings.AutoFindEnabled;
            else if (key.Equals("autoTest", StringComparison.OrdinalIgnoreCase))
                _pool.Settings.AutoTestEnabled = !_pool.Settings.AutoTestEnabled;
            else if (key.Equals("workingMonitor", StringComparison.OrdinalIgnoreCase))
                _pool.Settings.WorkingMonitorEnabled = !_pool.Settings.WorkingMonitorEnabled;
            else
                return Results.BadRequest();

            _pool.Save();
            return Results.Ok(_pool.Settings);
        });

        // Multi-API Key management
        _app.MapGet("/api/keys", () => Results.Ok(new
        {
            LegacyKey = _pool.Settings.WebApiKey,
            Keys = _pool.Settings.ApiKeys
        }));

        _app.MapPost("/api/keys", async (HttpRequest req) =>
        {
            using var doc = await JsonDocument.ParseAsync(req.Body);
            var root = doc.RootElement;
            var name = root.TryGetProperty("name", out var nEl) ? (nEl.GetString() ?? "API Key").Trim() : "API Key";
            var customKey = root.TryGetProperty("key", out var kEl) ? (kEl.GetString() ?? "").Trim() : "";
            var entry = new ApiKeyEntry
            {
                Name = string.IsNullOrWhiteSpace(name) ? "API Key" : name,
                Key = string.IsNullOrWhiteSpace(customKey) ? $"cp_{Guid.NewGuid():N}"[..27] : customKey,
                Enabled = true,
                CreatedUtc = DateTime.UtcNow
            };
            _pool.Settings.ApiKeys.Add(entry);
            _pool.Save();
            return Results.Ok(entry);
        });

        _app.MapPost("/api/keys/{id}/toggle", (string id) =>
        {
            var match = _pool.Settings.ApiKeys.FirstOrDefault(k => k.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (match == null) return Results.NotFound();
            match.Enabled = !match.Enabled;
            _pool.Save();
            return Results.Ok(match);
        });

        _app.MapDelete("/api/keys/{id}", (string id) =>
        {
            int removed = _pool.Settings.ApiKeys.RemoveAll(k => k.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (removed == 0) return Results.NotFound();
            _pool.Save();
            return Results.Ok();
        });

        // Scheduled Sync Publishers (FTP, SSH/SFTP, Network/SMB, Email, Web POST, MySQL)
        _app.MapGet("/api/publishers", () => Results.Ok(_pool.Settings.Publishers));

        _app.MapPost("/api/publishers", async (HttpRequest req) =>
        {
            var cfg = await JsonSerializer.DeserializeAsync<SyncPublisherConfig>(req.Body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (cfg == null) return Results.BadRequest();
            _pool.Settings.Publishers.Add(cfg);
            _pool.Save();
            return Results.Ok(cfg);
        });

        _app.MapPost("/api/publishers/{id}/run", async (string id) =>
        {
            var pub = _pool.Settings.Publishers.FirstOrDefault(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (pub == null) return Results.NotFound();
            var (ok, msg) = await ProxyPublishers.ExecuteAsync(pub, _pool);
            pub.LastRunUtc = DateTime.UtcNow;
            pub.LastStatus = (ok ? "OK: " : "ERR: ") + msg;
            _pool.Save();
            return Results.Ok(new { Success = ok, Message = msg, Publisher = pub });
        });

        _app.MapPost("/api/publishers/{id}/toggle", (string id) =>
        {
            var pub = _pool.Settings.Publishers.FirstOrDefault(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (pub == null) return Results.NotFound();
            pub.Enabled = !pub.Enabled;
            _pool.Save();
            return Results.Ok(pub);
        });

        _app.MapDelete("/api/publishers/{id}", (string id) =>
        {
            int rm = _pool.Settings.Publishers.RemoveAll(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (rm == 0) return Results.NotFound();
            _pool.Save();
            return Results.Ok();
        });

        // Proxies CRUD & operations
        _app.MapGet("/api/proxies", (string? q, string? proto, string? country, string? tag, string? tier, string? ipType, bool? aliveOnly, bool? notBlacklisted, double? minScore, double? maxScore, int? limit, int? page, int? pageSize) =>
        {
            var seq = _pool.GetAll().AsEnumerable();
            if (!string.IsNullOrWhiteSpace(tier) && !tier.Equals("all", StringComparison.OrdinalIgnoreCase))
            {
                if (tier.Equals("working", StringComparison.OrdinalIgnoreCase))
                    seq = seq.Where(p => p.Tier == PoolTier.Working && p.IsAlive && !p.IsQuarantined && p.ConsecutiveFails == 0);
                else if (tier.Equals("discovered", StringComparison.OrdinalIgnoreCase))
                    seq = seq.Where(p => p.Tier == PoolTier.Discovered);
                else if (tier.Equals("trash", StringComparison.OrdinalIgnoreCase))
                    seq = seq.Where(p => p.Tier == PoolTier.Trash);
            }
            if (aliveOnly == true) seq = seq.Where(p => p.Tier == PoolTier.Working && p.IsAlive && !p.IsQuarantined && p.ConsecutiveFails == 0);
            if (notBlacklisted == true) seq = seq.Where(p => !p.IsBlacklisted && !p.Tags.Any(t => t.Equals("blacklisted", StringComparison.OrdinalIgnoreCase)));
            if (minScore.HasValue && minScore.Value > 0) seq = seq.Where(p => p.Score >= minScore.Value);
            if (maxScore.HasValue && maxScore.Value > 0) seq = seq.Where(p => p.Score <= maxScore.Value);
            if (!string.IsNullOrWhiteSpace(proto) && Enum.TryParse<ProxyProtocol>(proto, true, out var pr))
                seq = seq.Where(p => p.Protocol == pr);
            if (!string.IsNullOrWhiteSpace(ipType) && Enum.TryParse<ProxyIpType>(ipType, true, out var ipt))
                seq = seq.Where(p => p.IpType == ipt);
            if (!string.IsNullOrWhiteSpace(country))
                seq = seq.Where(p => p.CountryCode.Equals(country, StringComparison.OrdinalIgnoreCase) ||
                                     p.Country.Contains(country, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(tag))
                seq = seq.Where(p => p.Tags.Any(t => t.Equals(tag.Trim(), StringComparison.OrdinalIgnoreCase)));
            if (!string.IsNullOrWhiteSpace(q))
                seq = seq.Where(p => p.Address.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                                     p.Source.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                                     p.Asn.Contains(q, StringComparison.OrdinalIgnoreCase));

            var ordered = seq
                .OrderByDescending(p => p.IsAlive)
                .ThenByDescending(p => p.Pinned)
                .ThenByDescending(p => p.Score)
                .ThenBy(p => p.LatencyMs);

            if (page.HasValue)
            {
                int pSize = Math.Clamp(pageSize ?? 200, 1, 1000);
                int pNum = Math.Max(1, page.Value);
                var allFiltered = ordered.ToList();
                int totalCount = allFiltered.Count;
                int totalPages = Math.Max(1, (int)Math.Ceiling(totalCount / (double)pSize));
                if (pNum > totalPages) pNum = totalPages;
                var items = allFiltered.Skip((pNum - 1) * pSize).Take(pSize).ToList();
                return Results.Ok(new
                {
                    Items = items,
                    TotalCount = totalCount,
                    Page = pNum,
                    PageSize = pSize,
                    TotalPages = totalPages
                });
            }

            int maxRows = limit.HasValue ? (limit.Value <= 0 ? 10000 : limit.Value) : 10000;
            return Results.Ok(ordered.Take(maxRows).ToList());
        });

        _app.MapPost("/api/proxies/import", async (HttpRequest req) =>
        {
            using var doc = await JsonDocument.ParseAsync(req.Body);
            var text = doc.RootElement.TryGetProperty("text", out var t) ? (t.GetString() ?? "") : "";
            var protoStr = doc.RootElement.TryGetProperty("protocol", out var p) ? (p.GetString() ?? "Http") : "Http";
            bool isVip = doc.RootElement.TryGetProperty("vip", out var vEl) && vEl.GetBoolean();
            Enum.TryParse<ProxyProtocol>(protoStr, true, out var proto);

            var parsed = ProxyFinder.ParseText(text, proto, isVip ? "vip-import" : "web-import");
            if (isVip)
            {
                foreach (var item in parsed)
                {
                    item.Pinned = true;
                    if (!item.Tags.Contains("vip")) item.Tags.Add("vip");
                }
            }
            int added = _pool.UpsertRange(parsed);
            return Results.Ok(new { Parsed = parsed.Count, Added = added });
        });

        _app.MapPost("/api/proxies/check-all", (bool? onlyUnchecked) =>
        {
            var (started, total) = StartCheckAll(onlyUnchecked == true);
            if (!started)
                return Results.Conflict(new { Message = "Check already in progress" });
            return Results.Ok(new { Started = true, Total = total });
        });

        _app.MapPost("/api/proxies/check-one", async (string id) =>
        {
            var match = _pool.GetAll().FirstOrDefault(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (match == null) return Results.NotFound();
            var res = await _checker.CheckAsync(match, _pool.Settings.CheckTimeoutMs, _pool.Settings.TestUrl);
            _pool.UpsertRange(new[] { res }, preserveStats: false);
            return Results.Ok(res);
        });

        _app.MapPost("/api/proxies/benchmark", async (string? id) =>
        {
            if (!string.IsNullOrWhiteSpace(id))
            {
                var match = _pool.GetAll().FirstOrDefault(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
                if (match == null) return Results.NotFound();
                await _checker.RunQualityBenchmarkAsync(match, Math.Max(_pool.Settings.CheckTimeoutMs, 7000));
                _pool.Save();
                return Results.Ok(match);
            }

            var topAlive = _pool.GetAlive().Take(25).ToList();
            foreach (var p in topAlive)
                await _checker.RunQualityBenchmarkAsync(p, Math.Max(_pool.Settings.CheckTimeoutMs, 7000));
            _pool.Save();
            return Results.Ok(new { Benchmarked = topAlive.Count });
        });

        _app.MapPost("/api/proxies/pin", (string id) =>
        {
            var match = _pool.GetAll().FirstOrDefault(p => p.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (match == null) return Results.NotFound();
            match.Pinned = !match.Pinned;
            _pool.Save();
            return Results.Ok(match);
        });

        _app.MapDelete("/api/proxies", (string id) =>
        {
            return _pool.Remove(id) ? Results.Ok() : Results.NotFound();
        });

        _app.MapPost("/api/proxies/clean-dead", () =>
        {
            int removed = _pool.RemoveDead();
            return Results.Ok(new { Removed = removed });
        });

        _app.MapPost("/api/proxies/empty-trash", () =>
        {
            int removed = _pool.EmptyTrash();
            return Results.Ok(new { Removed = removed });
        });

        _app.MapPost("/api/proxies/restore-trash", (string id) =>
        {
            return _pool.RestoreFromTrash(id) ? Results.Ok() : Results.NotFound();
        });

        _app.MapPost("/api/proxies/ban", (string id) =>
        {
            return _pool.BanToTrash(id) ? Results.Ok() : Results.NotFound();
        });

        _app.MapPost("/api/proxies/blacklist", (string id) =>
        {
            return _pool.ToggleBlacklist(id) ? Results.Ok() : Results.NotFound();
        });

        _app.MapPost("/api/proxies/check-tier", (string tier) =>
        {
            if (Interlocked.CompareExchange(ref _isCheckingBatch, 1, 0) != 0)
                return Results.Conflict(new { Message = "Batch check already running" });

            var targets = tier.Equals("working", StringComparison.OrdinalIgnoreCase)
                ? _pool.GetWorking().ToList()
                : _pool.GetDiscovered().Take(600).ToList();

            int conc = tier.Equals("working", StringComparison.OrdinalIgnoreCase)
                ? Math.Clamp(_pool.Settings.WorkingCheckConcurrency, 1, 300)
                : Math.Clamp(_pool.Settings.DiscoveredCheckConcurrency, 1, 300);

            CheckedCount = 0;
            CheckTotal = targets.Count;
            _ = Task.Run(async () =>
            {
                try
                {
                    await _checker.CheckBatchAsync(targets, conc, _pool.Settings.CheckTimeoutMs, _pool.Settings.TestUrl,
                        (item, done, tot) =>
                        {
                            CheckedCount = done;
                            _pool.UpsertRange(new[] { item }, preserveStats: false);
                        },
                        collectResults: false);
                }
                finally { Interlocked.Exchange(ref _isCheckingBatch, 0); }
            });
            return Results.Accepted(value: new { Tier = tier, Queued = targets.Count });
        });

        _app.MapGet("/api/proxies/export", (string? format, string? tier, string? country, string? ipType, string? tag) =>
        {
            var fmt = (format ?? "uri").ToLowerInvariant();
            var content = _pool.ExportFormatted(fmt, tier ?? "working", country, ipType, tag);
            var mime = fmt == "json" ? "application/json" : fmt == "csv" ? "text/csv" : fmt == "proxifier" ? "application/xml" : "text/plain";
            return Results.Text(content, mime, Encoding.UTF8);
        });

        // Analytics & Country x IP Type Matrix (Items 4 & 5)
        _app.MapGet("/api/analytics", () =>
        {
            var all = _pool.GetAll();
            var working = _pool.GetWorking();
            var matrix = working
                .GroupBy(p => string.IsNullOrWhiteSpace(p.CountryCode) ? "??" : p.CountryCode.ToUpperInvariant())
                .Select(g => new
                {
                    Country = g.Key,
                    Total = g.Count(),
                    Mobile = g.Count(x => x.IpType == ProxyIpType.Mobile),
                    Residential = g.Count(x => x.IpType == ProxyIpType.Residential),
                    Datacenter = g.Count(x => x.IpType == ProxyIpType.Datacenter),
                    AvgLatencyMs = (int)g.Average(x => x.LatencyMs)
                })
                .OrderByDescending(x => x.Total)
                .Take(20)
                .ToList();

            var topPorts = _pool.GetTopPortsAllTime(15);

            var protocolBreakdown = working
                .GroupBy(p => p.Protocol.ToString())
                .Select(g => new { Protocol = g.Key, Count = g.Count() })
                .OrderByDescending(x => x.Count)
                .ToList();

            var anonymityBreakdown = working
                .GroupBy(p => p.Anonymity.ToString())
                .Select(g => new { Level = g.Key, Count = g.Count() })
                .OrderByDescending(x => x.Count)
                .ToList();

            var latencyBuckets = new
            {
                FastUnder300 = working.Count(p => p.LatencyMs > 0 && p.LatencyMs < 300),
                Medium300To1000 = working.Count(p => p.LatencyMs >= 300 && p.LatencyMs <= 1000),
                SlowOver1000 = working.Count(p => p.LatencyMs > 1000)
            };

            var wafStats = new
            {
                CloudflareOk = working.Count(p => p.Tags.Any(t => t.Equals("cf_ok", StringComparison.OrdinalIgnoreCase))),
                GoogleOk = working.Count(p => p.Tags.Any(t => t.Equals("google_ok", StringComparison.OrdinalIgnoreCase))),
                TlsVerified = working.Count(p => p.TlsVerified == true),
                UdpSupported = working.Count(p => p.SupportsUdp),
                Blacklisted = all.Count(p => p.IsBlacklisted || p.Tags.Any(t => t.Equals("blacklisted", StringComparison.OrdinalIgnoreCase)))
            };

            var topTraffic = all
                .Where(p => p.TotalBytesTransferred > 0 || p.SuccessCount > 0)
                .OrderByDescending(p => p.TotalBytesTransferred)
                .ThenByDescending(p => p.SuccessCount)
                .Take(10)
                .Select(p => new { p.Address, p.Protocol, p.IpType, p.CountryCode, p.SuccessCount, p.FailCount, p.UptimePercent, p.TotalBytesTransferred })
                .ToList();

            return Results.Ok(new
            {
                Telemetry = _pool.TelemetryHistory.ToList(),
                CountryMatrix = matrix,
                TopPorts = topPorts,
                ProtocolBreakdown = protocolBreakdown,
                AnonymityBreakdown = anonymityBreakdown,
                LatencyBuckets = latencyBuckets,
                WafStats = wafStats,
                TopProxies = topTraffic
            });
        });

        // Raw Request Lab (Item 2)
        _app.MapPost("/api/request-lab/send", async (HttpRequest req) =>
        {
            using var doc = await JsonDocument.ParseAsync(req.Body);
            var root = doc.RootElement;
            var methodStr = root.TryGetProperty("method", out var mEl) ? (mEl.GetString() ?? "GET") : "GET";
            var targetUrl = root.TryGetProperty("url", out var uEl) ? (uEl.GetString() ?? "http://httpbin.org/headers") : "http://httpbin.org/headers";
            var headersRaw = root.TryGetProperty("headers", out var hEl) ? (hEl.GetString() ?? "") : "";
            var bodyRaw = root.TryGetProperty("body", out var bEl) ? (bEl.GetString() ?? "") : "";
            var mode = root.TryGetProperty("mode", out var mdEl) ? (mdEl.GetString() ?? "router") : "router";
            var proxyId = root.TryGetProperty("proxyId", out var pidEl) ? pidEl.GetString() : null;
            var country = root.TryGetProperty("country", out var cEl) ? cEl.GetString() : null;
            var ipType = root.TryGetProperty("ipType", out var itEl) ? itEl.GetString() : null;
            var tag = root.TryGetProperty("tag", out var tgEl) ? tgEl.GetString() : null;
            var repeat = root.TryGetProperty("repeat", out var repEl) && repEl.TryGetInt32(out var rVal) ? Math.Clamp(rVal, 1, 500) : 1;
            var concurrency = root.TryGetProperty("concurrency", out var concEl) && concEl.TryGetInt32(out var cVal) ? Math.Clamp(cVal, 1, 50) : 10;

            var headerPairs = headersRaw.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(line => (Idx: line.IndexOf(':'), Line: line))
                .Where(x => x.Idx > 0)
                .Select(x => (Key: x.Line[..x.Idx].Trim(), Val: x.Line[(x.Idx + 1)..].Trim()))
                .ToList();

            async Task<(bool Success, int StatusCode, long LatencyMs, string Headers, string Body, string ProxyLabel)> SendOnceAsync(ProxyEntry? specificProxy)
            {
                var reqSw = System.Diagnostics.Stopwatch.StartNew();
                string proxyLabel = mode == "direct" ? "Direct" : $"Router :{_pool.Router.HttpPort}";
                try
                {
                    var handler = new HttpClientHandler { UseProxy = false };
                    if (specificProxy != null)
                    {
                        var scheme = specificProxy.Protocol == ProxyProtocol.Https ? "http" : specificProxy.Protocol.ToString().ToLowerInvariant();
                        var wp = new System.Net.WebProxy($"{scheme}://{specificProxy.Host}:{specificProxy.Port}");
                        if (!string.IsNullOrWhiteSpace(specificProxy.Username))
                            wp.Credentials = new System.Net.NetworkCredential(specificProxy.Username, specificProxy.Password ?? "");
                        handler.Proxy = wp;
                        handler.UseProxy = true;
                        proxyLabel = specificProxy.UriString;
                    }
                    else if (mode == "proxy" && !string.IsNullOrWhiteSpace(proxyId))
                    {
                        var p = _pool.GetAll().FirstOrDefault(x => x.Id.Equals(proxyId, StringComparison.OrdinalIgnoreCase));
                        if (p != null)
                        {
                            var scheme = p.Protocol == ProxyProtocol.Https ? "http" : p.Protocol.ToString().ToLowerInvariant();
                            var wp = new System.Net.WebProxy($"{scheme}://{p.Host}:{p.Port}");
                            if (!string.IsNullOrWhiteSpace(p.Username))
                                wp.Credentials = new System.Net.NetworkCredential(p.Username, p.Password ?? "");
                            handler.Proxy = wp;
                            handler.UseProxy = true;
                            proxyLabel = p.UriString;
                        }
                    }
                    else if (mode != "direct")
                    {
                        var wp = new System.Net.WebProxy($"http://127.0.0.1:{_pool.Router.HttpPort}");
                        var userParts = new List<string> { string.IsNullOrWhiteSpace(_pool.Router.AuthUsername) ? "lab" : _pool.Router.AuthUsername };
                        if (!string.IsNullOrWhiteSpace(country)) userParts.Add($"country-{country.Trim()}");
                        if (!string.IsNullOrWhiteSpace(ipType)) userParts.Add($"iptype-{ipType.Trim().ToLowerInvariant()}");
                        if (!string.IsNullOrWhiteSpace(tag)) userParts.Add($"tag-{tag.Trim()}");
                        if (userParts.Count > 1 || _pool.Router.RequireAuth)
                            wp.Credentials = new System.Net.NetworkCredential(string.Join("-", userParts), _pool.Router.AuthPassword ?? "");
                        handler.Proxy = wp;
                        handler.UseProxy = true;
                    }

                    using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
                    using var msg = new HttpRequestMessage(new HttpMethod(methodStr.ToUpperInvariant()), targetUrl);
                    foreach (var (k, v) in headerPairs)
                        msg.Headers.TryAddWithoutValidation(k, v);
                    if (!string.IsNullOrEmpty(bodyRaw) && methodStr != "GET" && methodStr != "HEAD")
                        msg.Content = new StringContent(bodyRaw, Encoding.UTF8, "application/json");

                    var resp = await http.SendAsync(msg);
                    var respBody = await resp.Content.ReadAsStringAsync();
                    var respHeaders = string.Join("\n", resp.Headers.Select(h => $"{h.Key}: {string.Join(", ", h.Value)}"));
                    if ((int)resp.StatusCode == 502 && mode != "direct" && mode != "proxy" && specificProxy == null && string.IsNullOrWhiteSpace(respBody))
                    {
                        Uri.TryCreate(targetUrl, UriKind.Absolute, out var targetUri);
                        ProxyIpType? parsedIp = Enum.TryParse<ProxyIpType>(ipType?.Trim(), true, out var ipt) ? ipt : null;
                        var diag = _pool.ExplainNoRouterProxy(targetUri?.Host, country, tag, parsedIp);
                        if (!string.IsNullOrEmpty(diag))
                            respBody = diag;
                    }
                    return (true, (int)resp.StatusCode, reqSw.ElapsedMilliseconds, respHeaders, respBody.Length > 16000 ? respBody[..16000] : respBody, proxyLabel);
                }
                catch (Exception ex)
                {
                    var errText = ex.Message;
                    if (mode != "direct" && mode != "proxy" && specificProxy == null)
                    {
                        Uri.TryCreate(targetUrl, UriKind.Absolute, out var targetUri);
                        ProxyIpType? parsedIp = Enum.TryParse<ProxyIpType>(ipType?.Trim(), true, out var ipt) ? ipt : null;
                        var diag = _pool.ExplainNoRouterProxy(targetUri?.Host, country, tag, parsedIp);
                        if (!string.IsNullOrEmpty(diag))
                            errText = $"{errText}\n\n[Router Diagnostic] {diag}";
                    }
                    return (false, 0, reqSw.ElapsedMilliseconds, "", errText, proxyLabel);
                }
            }

            bool isPoolBatch = mode == "pool_each" || mode == "pool_random";
            if (mode != "direct" && mode != "proxy" && !isPoolBatch && !_router.IsRunning)
            {
                const string notRunningMsg = "Local router is not running. Enable the router in Router settings.";
                if (repeat == 1)
                    return Results.Ok(new { IsBatch = false, Success = false, StatusCode = 0, LatencyMs = 0L, Headers = "", Body = notRunningMsg });
                return Results.Ok(new { IsBatch = true, Total = 0, SuccessCount = 0, FailCount = 0, AvgLatencyMs = 0L, ElapsedMs = 0L, Results = Array.Empty<object>(), Error = notRunningMsg });
            }
            if (!isPoolBatch && repeat == 1)
            {
                var one = await SendOnceAsync(null);
                return Results.Ok(new
                {
                    IsBatch = false,
                    one.Success,
                    one.StatusCode,
                    one.LatencyMs,
                    one.Headers,
                    one.Body
                });
            }

            var targets = new List<ProxyEntry?>();
            if (isPoolBatch)
            {
                var candidates = _pool.GetWorking().Where(p => p.Protocol == ProxyProtocol.Http || p.Protocol == ProxyProtocol.Https);
                if (!string.IsNullOrWhiteSpace(country))
                    candidates = candidates.Where(p => p.CountryCode.Equals(country.Trim(), StringComparison.OrdinalIgnoreCase));
                if (!string.IsNullOrWhiteSpace(ipType) && Enum.TryParse<ProxyIpType>(ipType.Trim(), true, out var ipt))
                    candidates = candidates.Where(p => p.IpType == ipt);
                if (!string.IsNullOrWhiteSpace(tag))
                    candidates = candidates.Where(p => p.Tags.Any(t => t.Equals(tag.Trim(), StringComparison.OrdinalIgnoreCase)));
                var poolList = candidates.ToList();
                if (poolList.Count == 0)
                    return Results.Ok(new { IsBatch = true, Total = 0, SuccessCount = 0, FailCount = 0, AvgLatencyMs = 0L, ElapsedMs = 0L, Results = Array.Empty<object>(), Error = "No matching working HTTP/HTTPS proxies in pool." });

                if (mode == "pool_each")
                {
                    foreach (var p in poolList.Take(500))
                        for (int r = 0; r < repeat; r++)
                            targets.Add(p);
                }
                else
                {
                    var rng = Random.Shared;
                    for (int r = 0; r < repeat; r++)
                        targets.Add(poolList[rng.Next(poolList.Count)]);
                }
            }
            else
            {
                for (int r = 0; r < repeat; r++) targets.Add(null);
            }

            var batchSw = System.Diagnostics.Stopwatch.StartNew();
            using var sem = new SemaphoreSlim(concurrency);
            var tasks = targets.Select(async (p, idx) =>
            {
                await sem.WaitAsync();
                try
                {
                    var res = await SendOnceAsync(p);
                    return new
                    {
                        Index = idx + 1,
                        Proxy = res.ProxyLabel,
                        res.Success,
                        res.StatusCode,
                        res.LatencyMs,
                        Error = res.Success ? "" : (res.Body.Length > 80 ? res.Body[..80] : res.Body)
                    };
                }
                finally { sem.Release(); }
            });
            var batchResults = await Task.WhenAll(tasks);
            int okCount = batchResults.Count(x => x.Success);
            long avgMs = okCount > 0 ? (long)batchResults.Where(x => x.Success).Average(x => x.LatencyMs) : 0;

            return Results.Ok(new
            {
                IsBatch = true,
                Total = batchResults.Length,
                SuccessCount = okCount,
                FailCount = batchResults.Length - okCount,
                AvgLatencyMs = avgMs,
                ElapsedMs = batchSw.ElapsedMilliseconds,
                Results = batchResults
            });
        });

        // Multi-Port Virtual Gateways (Item 11)
        _app.MapPost("/api/router/gateways", async (HttpRequest req) =>
        {
            var gw = await JsonSerializer.DeserializeAsync<VirtualGatewayConfig>(req.Body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (gw == null || gw.Port <= 0) return Results.BadRequest();
            _pool.Router.VirtualGateways.RemoveAll(g => g.Port == gw.Port);
            _pool.Router.VirtualGateways.Add(gw);
            _pool.Save();
            if (_router.IsRunning) { _router.Stop(); _router.Start(); }
            return Results.Ok(_pool.Router.VirtualGateways);
        });

        _app.MapDelete("/api/router/gateways/{port:int}", (int port) =>
        {
            _pool.Router.VirtualGateways.RemoveAll(g => g.Port == port);
            _pool.Save();
            if (_router.IsRunning) { _router.Stop(); _router.Start(); }
            return Results.Ok(_pool.Router.VirtualGateways);
        });

        _app.MapPost("/api/proxies/tag", async (HttpRequest req) =>
        {
            using var doc = await JsonDocument.ParseAsync(req.Body);
            var root = doc.RootElement;
            var id = root.TryGetProperty("id", out var idEl) ? idEl.GetString() : null;
            var tag = root.TryGetProperty("tag", out var tEl) ? tEl.GetString() : null;
            var action = root.TryGetProperty("action", out var aEl) ? aEl.GetString() : "add";
            if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(tag))
                return Results.BadRequest();

            bool ok = string.Equals(action, "remove", StringComparison.OrdinalIgnoreCase)
                ? _pool.RemoveTag(id, tag)
                : _pool.AddTag(id, tag);
            return ok ? Results.Ok() : Results.NotFound();
        });

        _app.MapPost("/api/proxies/recover-quarantined", async () =>
        {
            var targets = _pool.GetQuarantinedForRecovery();
            if (targets.Count == 0)
                return Results.Ok(new { Checked = 0, Recovered = 0 });
            var res = await _checker.CheckBatchAsync(targets, Math.Min(25, _pool.Settings.CheckConcurrency), _pool.Settings.CheckTimeoutMs, _pool.Settings.TestUrl);
            _pool.UpsertRange(res, preserveStats: false);
            int recovered = res.Count(p => p.IsAlive && !p.IsQuarantined);
            return Results.Ok(new { Checked = res.Count, Recovered = recovered });
        });

        _app.MapPost("/api/proxies/prune-expired", () =>
        {
            int pruned = _pool.PruneExpiredDead();
            return Results.Ok(new { Pruned = pruned });
        });

        _app.MapGet("/api/proxies/backup", () =>
        {
            var json = _pool.ExportBackupJson();
            return Results.File(Encoding.UTF8.GetBytes(json), "application/json", $"checkproxy-backup-{DateTime.UtcNow:yyyyMMdd-HHmm}.json");
        });

        _app.MapPost("/api/proxies/restore", async (HttpRequest req) =>
        {
            using var doc = await JsonDocument.ParseAsync(req.Body);
            var root = doc.RootElement;
            var json = root.TryGetProperty("json", out var jEl) ? jEl.GetString() : null;
            bool merge = !root.TryGetProperty("merge", out var mEl) || mEl.GetBoolean();
            if (string.IsNullOrWhiteSpace(json))
                return Results.BadRequest(new { Error = "Missing backup json" });
            try
            {
                var (addedProxies, mergedSources) = _pool.ImportBackupJson(json, merge);
                return Results.Ok(new { AddedProxies = addedProxies, MergedSources = mergedSources });
            }
            catch (Exception ex)
            {
                return Results.BadRequest(new { Error = ex.Message });
            }
        });

        // Finder & Sources
        _app.MapGet("/api/sources", () =>
        {
            _pool.RefreshSourceYieldStats();
            return Results.Ok(_pool.Sources);
        });

        _app.MapPost("/api/finder/scan-cidr", async (string cidr, string? ports, bool? autoCheck) =>
        {
            if (string.IsNullOrWhiteSpace(cidr)) return Results.BadRequest();
            var portList = (ports ?? "8080,3128,1080,8888")
                .Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(s => int.TryParse(s.Trim(), out int p) ? p : 0)
                .Where(p => p > 0 && p <= 65535)
                .Distinct()
                .ToArray();
            if (portList.Length == 0) portList = new[] { 8080, 3128, 1080 };

            var found = await ProxyFinder.ScanCidrAsync(cidr, portList);
            int added = _pool.UpsertRange(found);
            if (autoCheck == true && found.Count > 0)
            {
                _ = Task.Run(async () =>
                {
                    var res = await _checker.CheckBatchAsync(found, _pool.Settings.CheckConcurrency, _pool.Settings.CheckTimeoutMs, _pool.Settings.TestUrl);
                    _pool.UpsertRange(res, preserveStats: false);
                });
            }
            return Results.Ok(new { Found = found.Count, Added = added });
        });

        _app.MapPost("/api/finder/local-tunnels", async () =>
        {
            var found = await ProxyFinder.DiscoverLocalTunnelsAsync();
            int added = _pool.UpsertRange(found, preserveStats: false);
            return Results.Ok(new { Found = found.Count, Added = added, Tunnels = found });
        });

        _app.MapPost("/api/sources", async (HttpRequest req) =>
        {
            var src = await JsonSerializer.DeserializeAsync<ProxySourceConfig>(req.Body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (src == null || string.IsNullOrWhiteSpace(src.Url)) return Results.BadRequest();
            _pool.Sources.Add(src);
            _pool.Save();
            return Results.Ok(_pool.Sources);
        });

        _app.MapPost("/api/sources/toggle", (int index) =>
        {
            if (index < 0 || index >= _pool.Sources.Count) return Results.NotFound();
            _pool.Sources[index].Enabled = !_pool.Sources[index].Enabled;
            _pool.Save();
            return Results.Ok(_pool.Sources);
        });

        _app.MapPost("/api/sources/bulk", async (HttpRequest req) =>
        {
            using var doc = await JsonDocument.ParseAsync(req.Body);
            var urlsText = doc.RootElement.TryGetProperty("urls", out var u) ? (u.GetString() ?? "") : "";
            var protoStr = doc.RootElement.TryGetProperty("protocol", out var p) ? (p.GetString() ?? "Http") : "Http";
            Enum.TryParse<ProxyProtocol>(protoStr, true, out var proto);

            int added = 0;
            foreach (var raw in urlsText.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
            {
                var line = raw.Trim();
                if (!Uri.TryCreate(line, UriKind.Absolute, out var uri) ||
                    (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
                    continue;
                if (_pool.Sources.Any(s => s.Url.Equals(line, StringComparison.OrdinalIgnoreCase)))
                    continue;

                var guessProto = line.Contains("socks5", StringComparison.OrdinalIgnoreCase) ? ProxyProtocol.Socks5
                    : (line.Contains("socks4", StringComparison.OrdinalIgnoreCase) ? ProxyProtocol.Socks4 : proto);

                _pool.Sources.Add(new ProxySourceConfig
                {
                    Name = uri.Host + (uri.Segments.Length > 1 ? "/" + uri.Segments[^1].Trim('/') : ""),
                    Url = line,
                    DefaultProtocol = guessProto,
                    Enabled = true
                });
                added++;
            }
            _pool.Save();
            return Results.Ok(new { Added = added, TotalSources = _pool.Sources.Count });
        });

        _app.MapPost("/api/sources/fetch-one", async (int index) =>
        {
            if (index < 0 || index >= _pool.Sources.Count) return Results.NotFound();
            var found = await ProxyFinder.FetchFromSourcesAsync(new[] { _pool.Sources[index] });
            int added = _pool.UpsertRange(found);
            _pool.Save();
            return Results.Ok(new { Found = found.Count, Added = added });
        });

        _app.MapPost("/api/sources/reset-defaults", () =>
        {
            int added = 0;
            foreach (var def in ProxyFinder.GetDefaultSources())
            {
                if (!_pool.Sources.Any(s => s.Url.Equals(def.Url, StringComparison.OrdinalIgnoreCase)))
                {
                    _pool.Sources.Add(def);
                    added++;
                }
            }
            _pool.Save();
            return Results.Ok(new { Added = added, TotalSources = _pool.Sources.Count });
        });

        _app.MapDelete("/api/sources/{index:int}", (int index) =>
        {
            if (index < 0 || index >= _pool.Sources.Count) return Results.NotFound();
            _pool.Sources.RemoveAt(index);
            _pool.Save();
            return Results.Ok(_pool.Sources);
        });

        _app.MapPost("/api/finder/run", async (bool? autoCheck) =>
        {
            var found = await ProxyFinder.FetchFromSourcesAsync(_pool.Sources);
            int added = _pool.UpsertRange(found);
            if (autoCheck == true && added > 0 && Interlocked.CompareExchange(ref _isCheckingBatch, 1, 0) == 0)
            {
                var uncheckedItems = _pool.GetAll().Where(p => p.LastCheckedUtc == null).ToList();
                CheckedCount = 0;
                CheckTotal = uncheckedItems.Count;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await _checker.CheckBatchAsync(uncheckedItems, _pool.Settings.CheckConcurrency,
                            _pool.Settings.CheckTimeoutMs, _pool.Settings.TestUrl,
                            (item, done, _) => { CheckedCount = done; _pool.UpsertRange(new[] { item }, false); },
                            collectResults: false);
                    }
                    finally { Interlocked.Exchange(ref _isCheckingBatch, 0); }
                });
            }
            return Results.Ok(new { Found = found.Count, Added = added });
        });

        // Router & Rules
        _app.MapGet("/api/router", () => Results.Ok(new { Config = _pool.Router, Stats = _router.GetStats() }));

        _app.MapPost("/api/router/toggle", () =>
        {
            if (_router.IsRunning) _router.Stop();
            else _router.Start();
            return Results.Ok(new { _router.IsRunning });
        });

        _app.MapPost("/api/router/strategy", (string strategy) =>
        {
            if (!Enum.TryParse<RotationStrategy>(strategy, true, out var st))
                return Results.BadRequest();
            _pool.Router.Strategy = st;
            _pool.Save();
            return Results.Ok(new { Strategy = st.ToString() });
        });

        _app.MapPost("/api/router/rules", async (HttpRequest req) =>
        {
            var rule = await JsonSerializer.DeserializeAsync<RoutingRule>(req.Body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (rule == null) return Results.BadRequest();
            _pool.Router.Rules.Add(rule);
            _pool.Save();
            return Results.Ok(_pool.Router.Rules);
        });

        _app.MapDelete("/api/router/rules/{id}", (string id) =>
        {
            _pool.Router.Rules.RemoveAll(r => r.Id == id);
            _pool.Save();
            return Results.Ok(_pool.Router.Rules);
        });

        // PAC auto-config endpoint for Windows / Browsers
        _app.MapGet("/proxy.pac", () =>
        {
            var sb = new StringBuilder();
            sb.AppendLine("function FindProxyForURL(url, host) {");
            sb.AppendLine("  if (isPlainHostName(host) || shExpMatch(host, '*.local') || isInNet(dnsResolve(host), '127.0.0.0', '255.0.0.0') || isInNet(dnsResolve(host), '192.168.0.0', '255.255.0.0') || isInNet(dnsResolve(host), '10.0.0.0', '255.0.0.0')) return 'DIRECT';");
            foreach (var r in _pool.Router.Rules.Where(x => x.Enabled && x.Direct))
            {
                sb.AppendLine($"  if (shExpMatch(host, '{r.DomainPattern}')) return 'DIRECT';");
            }
            sb.AppendLine($"  return 'PROXY 127.0.0.1:{_pool.Router.HttpPort}; SOCKS5 127.0.0.1:{_pool.Router.SocksPort}; DIRECT';");
            sb.AppendLine("}");
            return Results.Text(sb.ToString(), "application/x-ns-proxy-autoconfig");
        });

        // Windows System Proxy status & toggle (HKCU Internet Settings)
        _app.MapGet("/api/system-proxy", () =>
        {
            if (!OperatingSystem.IsWindows())
                return Results.Ok(new { Supported = false, Enabled = false, Server = "" });
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", false);
                int enabled = Convert.ToInt32(key?.GetValue("ProxyEnable", 0) ?? 0);
                string server = key?.GetValue("ProxyServer")?.ToString() ?? "";
                return Results.Ok(new { Supported = true, Enabled = enabled == 1, Server = server });
            }
            catch { return Results.Ok(new { Supported = true, Enabled = false, Server = "" }); }
        });

        _app.MapPost("/api/system-proxy/toggle", (bool enable) =>
        {
            if (!OperatingSystem.IsWindows())
                return Results.BadRequest(new { Message = "Windows only" });
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true);
            if (key == null) return Results.Problem("Registry key not found");

            if (enable)
            {
                key.SetValue("ProxyEnable", 1, Microsoft.Win32.RegistryValueKind.DWord);
                key.SetValue("ProxyServer", $"127.0.0.1:{_pool.Router.HttpPort}", Microsoft.Win32.RegistryValueKind.String);
                key.SetValue("ProxyOverride", "localhost;127.*;10.*;192.168.*;<local>", Microsoft.Win32.RegistryValueKind.String);
            }
            else
            {
                key.SetValue("ProxyEnable", 0, Microsoft.Win32.RegistryValueKind.DWord);
            }
            return Results.Ok(new { Enabled = enable, Server = enable ? $"127.0.0.1:{_pool.Router.HttpPort}" : "" });
        });

        // Service Emulation APIs & Direct Emulated Endpoints (/emulate/...)
        _app.MapGet("/api/emulation", () => Results.Ok(_pool.Emulation));

        _app.MapPost("/api/emulation", async (HttpRequest req) =>
        {
            var cfg = await JsonSerializer.DeserializeAsync<EmulationConfig>(req.Body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (cfg == null) return Results.BadRequest();
            _pool.Emulation.InterceptInRouter = cfg.InterceptInRouter;
            _pool.Emulation.EmulateHttpBin = cfg.EmulateHttpBin;
            _pool.Emulation.EmulateIpify = cfg.EmulateIpify;
            _pool.Emulation.EmulateIpApi = cfg.EmulateIpApi;
            _pool.Emulation.EmulateOpenAi = cfg.EmulateOpenAi;
            _pool.Emulation.EmulateProxyProviders = cfg.EmulateProxyProviders;
            _pool.Save();
            return Results.Ok(_pool.Emulation);
        });

        _app.MapPost("/api/emulation/mocks", async (HttpRequest req) =>
        {
            var mock = await JsonSerializer.DeserializeAsync<MockEndpointRule>(req.Body, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (mock == null) return Results.BadRequest();
            _pool.Emulation.CustomMocks.Add(mock);
            _pool.Save();
            return Results.Ok(_pool.Emulation.CustomMocks);
        });

        _app.MapDelete("/api/emulation/mocks/{id}", (string id) =>
        {
            _pool.Emulation.CustomMocks.RemoveAll(m => m.Id == id);
            _pool.Save();
            return Results.Ok(_pool.Emulation.CustomMocks);
        });

        _app.Map("/emulate/{**rest}", (HttpContext ctx) =>
        {
            var headers = ctx.Request.Headers.ToDictionary(h => h.Key, h => h.Value.ToString(), StringComparer.OrdinalIgnoreCase);
            var clientIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "127.0.0.1";
            var pathQ = ctx.Request.Path + ctx.Request.QueryString;
            var res = ServiceEmulator.TryMatch(_pool.Emulation, ctx.Request.Host.Host, pathQ, clientIp, headers, _pool, _router.GetStats());
            if (res == null) return Results.NotFound(new { Error = "No matching emulation profile" });
            return Results.Content(res.Body, res.ContentType, Encoding.UTF8, res.StatusCode);
        });

        // SSE live event stream (Item 22)
        _app.MapGet("/api/events", async (HttpContext ctx, CancellationToken reqCt) =>
        {
            ctx.Response.ContentType = "text/event-stream";
            ctx.Response.Headers["Cache-Control"] = "no-cache";
            var channel = System.Threading.Channels.Channel.CreateUnbounded<string>();

            void OnLog(RouterRequestLog log)
            {
                var json = JsonSerializer.Serialize(log);
                channel.Writer.TryWrite($"event: router_log\ndata: {json}\n\n");
            }

            _router.RequestLogged += OnLog;
            try
            {
                await ctx.Response.WriteAsync($"event: connected\ndata: {{\"ok\":true}}\n\n", reqCt);
                await ctx.Response.Body.FlushAsync(reqCt);

                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, reqCt);
                while (!linked.Token.IsCancellationRequested)
                {
                    if (await channel.Reader.WaitToReadAsync(linked.Token))
                    {
                        while (channel.Reader.TryRead(out var msg))
                        {
                            await ctx.Response.WriteAsync(msg, linked.Token);
                        }
                        await ctx.Response.Body.FlushAsync(linked.Token);
                    }
                }
            }
            catch (OperationCanceledException) { }
            finally
            {
                _router.RequestLogged -= OnLog;
            }
        });

        // Windows Startup toggle (Item 23)
        _app.MapGet("/api/system/startup", () => Results.Ok(new { Enabled = StartupManager.IsEnabled() }));
        _app.MapPost("/api/system/startup", (bool enable) =>
        {
            bool ok = StartupManager.SetEnabled(enable);
            return ok ? Results.Ok(new { Enabled = StartupManager.IsEnabled() }) : Results.Problem("Failed to update Windows startup key");
        });

        // Windows Service management
        _app.MapGet("/api/system/service", () => Results.Ok(WindowsServiceManager.GetStatus()));
        _app.MapPost("/api/system/service", (string action) =>
        {
            var (ok, msg) = action.ToLowerInvariant() switch
            {
                "install" => WindowsServiceManager.InstallAndStart(),
                "uninstall" => WindowsServiceManager.StopAndUninstall(),
                "start" => WindowsServiceManager.Start(),
                "stop" => WindowsServiceManager.Stop(),
                _ => (false, "Invalid action. Use install, uninstall, start, or stop.")
            };
            var status = WindowsServiceManager.GetStatus();
            return ok
                ? Results.Ok(new { Ok = true, Message = msg, Status = status })
                : Results.BadRequest(new { Ok = false, Message = msg, Status = status });
        });

        _app.MapPost("/api/system/restart", () =>
        {
            var exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath))
                return Results.Problem("Cannot determine executable path for restart.");

            try { _pool.Save(); } catch { }

            var args = Environment.GetCommandLineArgs().Skip(1)
                .Select(a => a.Contains(' ') || a.Contains('"') ? $"\"{a.Replace("\"", "\\\"")}\"" : a);
            var argLine = string.Join(" ", args);

            _ = Task.Run(async () =>
            {
                await Task.Delay(350);
                try
                {
                    if (!Environment.UserInteractive && OperatingSystem.IsWindows())
                    {
                        var svcCmd = $"timeout /t 2 /nobreak >nul & net stop CheckProxy >nul 2>&1 & net start CheckProxy >nul 2>&1";
                        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                        {
                            FileName = "cmd.exe",
                            Arguments = $"/c \"{svcCmd}\"",
                            CreateNoWindow = true,
                            UseShellExecute = false
                        });
                    }
                    else
                    {
                        var startCmd = string.IsNullOrWhiteSpace(argLine)
                            ? $"timeout /t 2 /nobreak >nul & start \"\" \"{exePath}\""
                            : $"timeout /t 2 /nobreak >nul & start \"\" \"{exePath}\" {argLine}";
                        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                        {
                            FileName = "cmd.exe",
                            Arguments = $"/c \"{startCmd}\"",
                            CreateNoWindow = true,
                            UseShellExecute = false
                        });
                    }
                }
                catch { }
                Environment.Exit(0);
            });

            return Results.Ok(new { Ok = true, Message = "Restarting CheckProxy..." });
        });

        // Test Route & Test Webhook (Items 20 & 24)
        _app.MapPost("/api/router/test-route", async (HttpRequest req) =>
        {
            using var doc = await JsonDocument.ParseAsync(req.Body);
            var targetUrl = doc.RootElement.TryGetProperty("url", out var uEl) ? uEl.GetString() : "http://httpbin.org/ip";
            if (string.IsNullOrWhiteSpace(targetUrl)) targetUrl = "http://httpbin.org/ip";

            var sw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                var handler = new HttpClientHandler
                {
                    Proxy = new System.Net.WebProxy($"http://127.0.0.1:{_pool.Router.HttpPort}"),
                    UseProxy = true
                };
                using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
                var resp = await http.GetAsync(targetUrl);
                var body = await resp.Content.ReadAsStringAsync();
                return Results.Ok(new
                {
                    Success = resp.IsSuccessStatusCode,
                    StatusCode = (int)resp.StatusCode,
                    LatencyMs = sw.ElapsedMilliseconds,
                    Snippet = body.Length > 300 ? body[..300] : body
                });
            }
            catch (Exception ex)
            {
                return Results.Ok(new { Success = false, StatusCode = 0, LatencyMs = sw.ElapsedMilliseconds, Snippet = ex.Message });
            }
        });

        _app.MapPost("/api/settings/test-webhook", async () =>
        {
            if (string.IsNullOrWhiteSpace(_pool.Settings.WebhookUrl))
                return Results.BadRequest(new { Error = "WebhookUrl is empty" });
            await WebhookNotifier.NotifyAsync(_pool.Settings.WebhookUrl, "test_ping", new
            {
                alive = _pool.GetAlive().Count,
                total = _pool.GetAll().Count
            });
            return Results.Ok(new { Sent = true });
        });

        await _app.StartAsync(ct);
    }

    public (bool Started, int Total) StartCheckAll(bool onlyUnchecked = false)
    {
        if (Interlocked.CompareExchange(ref _isCheckingBatch, 1, 0) != 0)
            return (false, CheckTotal);

        var targets = (onlyUnchecked
            ? _pool.GetAll().Where(p => p.LastCheckedUtc == null)
            : _pool.GetAll()).ToList();

        CheckedCount = 0;
        CheckTotal = targets.Count;

        _ = Task.Run(async () =>
        {
            try
            {
                await _checker.CheckBatchAsync(
                    targets,
                    _pool.Settings.CheckConcurrency,
                    _pool.Settings.CheckTimeoutMs,
                    _pool.Settings.TestUrl,
                    (checkedItem, done, total) =>
                    {
                        CheckedCount = done;
                        _pool.UpsertRange(new[] { checkedItem }, preserveStats: false);
                    },
                    collectResults: false);
            }
            finally
            {
                Interlocked.Exchange(ref _isCheckingBatch, 0);
            }
        });

        return (true, targets.Count);
    }

    public async Task StopAsync()
    {
        if (_app != null)
            await _app.StopAsync();
    }

    private static List<string> GetLocalLanIps()
    {
        var list = new List<string>();
        try
        {
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up ||
                    ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback)
                    continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                        !System.Net.IPAddress.IsLoopback(ua.Address))
                    {
                        var ip = ua.Address.ToString();
                        if (!ip.StartsWith("169.254.")) list.Add(ip);
                    }
                }
            }
        }
        catch { }
        return list.Distinct().ToList();
    }

    private static string LoadEmbeddedIndexHtml()
    {
        var asm = Assembly.GetExecutingAssembly();
        var resName = asm.GetManifestResourceNames().FirstOrDefault(n => n.EndsWith("index.html", StringComparison.OrdinalIgnoreCase));
        if (resName == null) return "<h1>CheckProxy Web UI resource missing</h1>";
        using var stream = asm.GetManifestResourceStream(resName)!;
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }
}
