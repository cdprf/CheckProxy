using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CheckProxy.Core;

public record PoolSummarySnapshot(
    int Total,
    int Working,
    int Discovered,
    int Unchecked,
    int Trash,
    int Quarantined,
    int AvgLatencyMs,
    long TotalBytesTransferred,
    int Mobile,
    int Residential,
    int Datacenter,
    int Unknown,
    List<string> Countries);

public class ProxyPoolState
{
    public List<ProxyEntry> Proxies { get; set; } = new();
    public List<ProxySourceConfig> Sources { get; set; } = new();
    public RouterConfig Router { get; set; } = new();
    public PoolSettings Settings { get; set; } = new();
    public EmulationConfig Emulation { get; set; } = new();
    public List<PortAllTimeStat> PortStats { get; set; } = new();
}

public class ProxyPool
{
    private readonly string _dataFilePath;
    private readonly ConcurrentDictionary<string, ProxyEntry> _proxies = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, PortAllTimeStat> _portStats = new();
    private readonly ConcurrentDictionary<string, (string ProxyId, DateTime ExpiresUtc)> _stickyMap = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _saveLock = new();
    private CancellationTokenSource? _saveDebounceCts;
    private int _roundRobinIndex;

    public List<ProxySourceConfig> Sources { get; private set; } = new();
    public RouterConfig Router { get; private set; } = new();
    public PoolSettings Settings { get; private set; } = new();
    public EmulationConfig Emulation { get; private set; } = new();

    // Live background worker telemetry
    public bool BgIsRunning { get; set; }
    public string BgActivity { get; set; } = "Idle";
    public int BgDone { get; set; }
    public int BgTotal { get; set; }
    public int BgConcurrency { get; set; }
    public ConcurrentQueue<TelemetryPoint> TelemetryHistory { get; } = new();

    public event Action? PoolChanged;

    public ProxyPool(string? dataDir = null)
    {
        var dir = dataDir ?? Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(dir);
        _dataFilePath = Path.Combine(dir, "pool.json");
        Load();
    }

    public void Load()
    {
        if (File.Exists(_dataFilePath))
        {
            try
            {
                ProxyPoolState? state;
                using (var fs = File.OpenRead(_dataFilePath))
                {
                    state = JsonSerializer.Deserialize<ProxyPoolState>(fs);
                }
                if (state != null)
                {
                    var strPool = new Dictionary<string, string>(StringComparer.Ordinal);
                    static string Dedup(Dictionary<string, string> pool, string s)
                    {
                        if (string.IsNullOrEmpty(s)) return string.Empty;
                        if (pool.TryGetValue(s, out var existing)) return existing;
                        pool[s] = s;
                        return s;
                    }

                    _proxies.Clear();
                    foreach (var p in state.Proxies)
                    {
                        p.Source = Dedup(strPool, p.Source);
                        p.Country = Dedup(strPool, p.Country);
                        p.CountryCode = Dedup(strPool, p.CountryCode);
                        p.Asn = Dedup(strPool, p.Asn);
                        p.Isp = Dedup(strPool, p.Isp);
                        p.LastError = Dedup(strPool, p.LastError);
                        _proxies[p.Id] = p;
                    }
                    Sources = state.Sources.Count > 0 ? state.Sources : ProxyFinder.GetDefaultSources();
                    // Merge any newly added default sources into existing config
                    foreach (var def in ProxyFinder.GetDefaultSources())
                    {
                        if (!Sources.Any(s => s.Url.Equals(def.Url, StringComparison.OrdinalIgnoreCase)))
                            Sources.Add(def);
                    }
                    Router = state.Router ?? new RouterConfig();
                    Settings = state.Settings ?? new PoolSettings();
                    Emulation = state.Emulation ?? new EmulationConfig();
                    foreach (var p in _proxies.Values)
                    {
                        if (p.IpType == ProxyIpType.Unknown && (!string.IsNullOrWhiteSpace(p.Asn) || !string.IsNullOrWhiteSpace(p.Isp)))
                            p.IpType = ProxyCheckerService.ClassifyIpType(p.Asn, p.Isp, false, false);
                        ApplyTierRules(p);
                    }
                    _portStats.Clear();
                    if (state.PortStats != null && state.PortStats.Count > 0)
                    {
                        foreach (var ps in state.PortStats)
                            _portStats[ps.Port] = ps;
                    }
                    else
                    {
                        foreach (var p in _proxies.Values)
                        {
                            bool worked = p.IsAlive || p.SuccessCount > 0 || p.EverWorked;
                            if (worked) p.EverWorked = true;
                            RecordPortStat(p.Port, isNewProxy: true, becameWorking: worked,
                                aliveLatencyMs: p.IsAlive && p.LatencyMs > 0 ? p.LatencyMs : 0,
                                aliveScore: p.IsAlive && p.Score > 0 ? p.Score : 0);
                        }
                    }
                    return;
                }
            }
            catch { }
        }

        Sources = ProxyFinder.GetDefaultSources();
        Router = new RouterConfig();
        Settings = new PoolSettings();
        Emulation = new EmulationConfig();
    }

    public void ScheduleSave(int delayMs = 800)
    {
        CancellationTokenSource cts;
        lock (_saveLock)
        {
            _saveDebounceCts?.Cancel();
            _saveDebounceCts?.Dispose();
            cts = new CancellationTokenSource();
            _saveDebounceCts = cts;
        }
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(delayMs, cts.Token);
                if (!cts.Token.IsCancellationRequested)
                    Save();
            }
            catch (TaskCanceledException) { }
        });
    }

    public void Save()
    {
        lock (_saveLock)
        {
            try
            {
                var state = new ProxyPoolState
                {
                    Proxies = _proxies.Values.ToList(),
                    Sources = Sources,
                    Router = Router,
                    Settings = Settings,
                    Emulation = Emulation,
                    PortStats = _portStats.Values.ToList()
                };
                var tmp = _dataFilePath + ".tmp";
                using (var fs = File.Create(tmp))
                {
                    JsonSerializer.Serialize(fs, state);
                }
                File.Move(tmp, _dataFilePath, overwrite: true);
            }
            catch { }
        }
    }

    public IReadOnlyCollection<ProxyEntry> GetAll() => _proxies.Values.ToList();

    public PoolSummarySnapshot GetSummarySnapshot()
    {
        int total = 0, working = 0, discovered = 0, uncheckedCount = 0, trash = 0, quarantined = 0;
        long latencySum = 0;
        int latencyCount = 0;
        long totalBytes = 0;
        int mobile = 0, residential = 0, datacenter = 0, unknown = 0;
        var countries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var p in _proxies.Values)
        {
            total++;
            totalBytes += p.TotalBytesTransferred;
            if (p.IsQuarantined) quarantined++;

            if (p.Tier == PoolTier.Working && p.IsAlive && !p.IsQuarantined && p.ConsecutiveFails == 0)
            {
                working++;
                latencySum += p.LatencyMs;
                latencyCount++;
                if (!string.IsNullOrWhiteSpace(p.CountryCode))
                    countries.Add(p.CountryCode);
                switch (p.IpType)
                {
                    case ProxyIpType.Mobile: mobile++; break;
                    case ProxyIpType.Residential: residential++; break;
                    case ProxyIpType.Datacenter: datacenter++; break;
                    default: unknown++; break;
                }
            }
            else if (p.Tier == PoolTier.Discovered)
            {
                discovered++;
                if (p.LastCheckedUtc == null) uncheckedCount++;
            }
            else if (p.Tier == PoolTier.Trash)
            {
                trash++;
            }
        }

        return new PoolSummarySnapshot(
            Total: total,
            Working: working,
            Discovered: discovered,
            Unchecked: uncheckedCount,
            Trash: trash,
            Quarantined: quarantined,
            AvgLatencyMs: latencyCount > 0 ? (int)(latencySum / latencyCount) : 0,
            TotalBytesTransferred: totalBytes,
            Mobile: mobile,
            Residential: residential,
            Datacenter: datacenter,
            Unknown: unknown,
            Countries: countries.OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ToList());
    }

    public IReadOnlyList<ProxyEntry> GetWorking() =>
        _proxies.Values.Where(p => p.Tier == PoolTier.Working && p.IsAlive && !p.IsQuarantined && p.ConsecutiveFails == 0)
            .OrderByDescending(p => p.Pinned)
            .ThenByDescending(p => p.Score)
            .ThenBy(p => p.LatencyMs)
            .ToList();

    public IReadOnlyList<ProxyEntry> GetAlive() => GetWorking();

    public IReadOnlyList<ProxyEntry> GetDiscovered() =>
        _proxies.Values.Where(p => p.Tier == PoolTier.Discovered)
            .OrderBy(p => p.LastCheckedUtc.HasValue ? 1 : 0)
            .ThenBy(p => p.ConsecutiveFails)
            .ThenBy(p => p.LastCheckedUtc ?? DateTime.MinValue)
            .ToList();

    public IReadOnlyList<ProxyEntry> GetUnchecked() =>
        _proxies.Values.Where(p => p.Tier == PoolTier.Discovered && p.LastCheckedUtc == null)
            .OrderByDescending(p => p.AddedUtc)
            .ToList();

    public IReadOnlyList<ProxyEntry> GetDiscoveredDueForRetest()
    {
        int mins = Math.Max(5, Settings.DiscoveredCheckIntervalMinutes);
        var cutoff = DateTime.UtcNow.AddMinutes(-mins);
        return _proxies.Values
            .Where(p => p.Tier == PoolTier.Discovered && (p.LastCheckedUtc == null || p.LastCheckedUtc <= cutoff))
            .OrderBy(p => p.LastCheckedUtc.HasValue ? 1 : 0)
            .ThenBy(p => p.ConsecutiveFails)
            .ThenBy(p => p.LastCheckedUtc ?? DateTime.MinValue)
            .ToList();
    }

    public IReadOnlyList<ProxyEntry> GetTrash() =>
        _proxies.Values.Where(p => p.Tier == PoolTier.Trash)
            .OrderByDescending(p => p.TrashedAtUtc ?? p.LastCheckedUtc)
            .ToList();

    private void ApplyTierRules(ProxyEntry p)
    {
        if (p.IsAlive && !p.IsQuarantined)
        {
            p.Tier = PoolTier.Working;
            p.TrashedAtUtc = null;
            return;
        }

        int trashThreshold = Math.Max(1, Settings.TrashAfterFails);
        if (!p.Pinned && !p.IsAlive && p.ConsecutiveFails >= trashThreshold)
        {
            if (p.Tier != PoolTier.Trash)
                p.TrashedAtUtc = DateTime.UtcNow;
            p.Tier = PoolTier.Trash;
            return;
        }

        if (p.Tier == PoolTier.Working && (!p.IsAlive || p.IsQuarantined))
            p.Tier = PoolTier.Discovered;
    }

    public int UpsertRange(IEnumerable<ProxyEntry> entries, bool preserveStats = true)
    {
        int added = 0;
        foreach (var e in entries)
        {
            if (_proxies.TryGetValue(e.Id, out var existing))
            {
                if (preserveStats && e.LastCheckedUtc == null)
                    continue;
                e.Pinned = existing.Pinned;
                e.EverWorked = existing.EverWorked;
                e.AddedUtc = existing.AddedUtc;
                e.TotalBytesTransferred = Math.Max(e.TotalBytesTransferred, existing.TotalBytesTransferred);
                e.MinLatencyMs = existing.MinLatencyMs > 0 && e.MinLatencyMs > 0 ? Math.Min(existing.MinLatencyMs, e.MinLatencyMs) : Math.Max(existing.MinLatencyMs, e.MinLatencyMs);
                e.MaxLatencyMs = Math.Max(existing.MaxLatencyMs, e.MaxLatencyMs);
                if (e.LastSuccessUtc == null) e.LastSuccessUtc = existing.LastSuccessUtc;
                if (e.IpType == ProxyIpType.Unknown && existing.IpType != ProxyIpType.Unknown) e.IpType = existing.IpType;
                if (string.IsNullOrWhiteSpace(e.Isp)) e.Isp = existing.Isp;
                if (e.IpType == ProxyIpType.Unknown && (!string.IsNullOrWhiteSpace(e.Asn) || !string.IsNullOrWhiteSpace(e.Isp)))
                    e.IpType = ProxyCheckerService.ClassifyIpType(e.Asn, e.Isp, false, false);
                if (existing.Tags.Count > 0)
                {
                    foreach (var t in existing.Tags)
                        if (!e.Tags.Any(x => x.Equals(t, StringComparison.OrdinalIgnoreCase)))
                            e.Tags.Add(t);
                }
                ApplyTierRules(e);
                _proxies[e.Id] = e;
                bool becameWorking = e.IsAlive && !e.EverWorked;
                if (becameWorking) e.EverWorked = true;
                RecordPortStat(e.Port, isNewProxy: false, becameWorking: becameWorking,
                    aliveLatencyMs: e.IsAlive && e.LatencyMs > 0 ? e.LatencyMs : 0,
                    aliveScore: e.IsAlive && e.Score > 0 ? e.Score : 0);
            }
            else
            {
                ApplyTierRules(e);
                bool becameWorking = e.IsAlive && !e.EverWorked;
                if (becameWorking) e.EverWorked = true;
                _proxies[e.Id] = e;
                added++;
                RecordPortStat(e.Port, isNewProxy: true, becameWorking: becameWorking,
                    aliveLatencyMs: e.IsAlive && e.LatencyMs > 0 ? e.LatencyMs : 0,
                    aliveScore: e.IsAlive && e.Score > 0 ? e.Score : 0);
            }

            if (e.LastCheckedUtc.HasValue && !string.IsNullOrWhiteSpace(e.Source))
            {
                UpdateSourceLastTested(e.Source, e.LastCheckedUtc.Value);
            }
        }
        ScheduleSave();
        PoolChanged?.Invoke();
        return added;
    }

    private void RecordPortStat(int port, bool isNewProxy, bool becameWorking, int aliveLatencyMs, double aliveScore)
    {
        if (port <= 0) return;
        var st = _portStats.GetOrAdd(port, p => new PortAllTimeStat { Port = p });
        lock (st)
        {
            if (isNewProxy) st.TotalSeen++;
            if (becameWorking) st.WorkingSeen++;
            if (aliveLatencyMs > 0)
            {
                st.LatencySumMs += aliveLatencyMs;
                st.LatencySamples++;
            }
            if (aliveScore > 0)
            {
                st.ScoreSum += aliveScore;
                st.ScoreSamples++;
            }
        }
    }

    public List<object> GetTopPortsAllTime(int limit = 15)
    {
        return _portStats.Values
            .Select(s =>
            {
                lock (s)
                {
                    return new
                    {
                        s.Port,
                        TotalCount = s.TotalSeen,
                        WorkingCount = s.WorkingSeen,
                        AvgLatencyMs = s.LatencySamples > 0 ? (int)(s.LatencySumMs / s.LatencySamples) : 0,
                        AvgScore = s.ScoreSamples > 0 ? Math.Round(s.ScoreSum / s.ScoreSamples, 1) : 0.0
                    };
                }
            })
            .OrderByDescending(x => x.WorkingCount)
            .ThenByDescending(x => x.TotalCount)
            .Take(limit)
            .Cast<object>()
            .ToList();
    }

    private void UpdateSourceLastTested(string sourceName, DateTime testedUtc)
    {
        foreach (var src in Sources)
        {
            if (src.Name.Equals(sourceName, StringComparison.OrdinalIgnoreCase))
            {
                if (!src.LastTestedUtc.HasValue || testedUtc > src.LastTestedUtc.Value)
                    src.LastTestedUtc = testedUtc;
                break;
            }
        }
    }

    public void RefreshSourceYieldStats()
    {
        var aliveBySource = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var lastTestedBySource = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in _proxies.Values)
        {
            if (string.IsNullOrWhiteSpace(p.Source)) continue;
            if (p.IsAlive && !p.IsQuarantined)
                aliveBySource[p.Source] = aliveBySource.GetValueOrDefault(p.Source) + 1;
            if (p.LastCheckedUtc.HasValue &&
                (!lastTestedBySource.TryGetValue(p.Source, out var prev) || p.LastCheckedUtc.Value > prev))
            {
                lastTestedBySource[p.Source] = p.LastCheckedUtc.Value;
            }
        }

        foreach (var src in Sources)
        {
            src.AliveCount = aliveBySource.TryGetValue(src.Name, out int cnt) ? cnt : 0;
            if (lastTestedBySource.TryGetValue(src.Name, out var testedUtc) &&
                (!src.LastTestedUtc.HasValue || testedUtc > src.LastTestedUtc.Value))
            {
                src.LastTestedUtc = testedUtc;
            }
        }
    }

    public string DropFolderPath
    {
        get
        {
            var d = Path.Combine(Path.GetDirectoryName(_dataFilePath)!, "drop");
            Directory.CreateDirectory(d);
            return d;
        }
    }

    public FileSystemWatcher StartDropFolderWatcher(Func<List<ProxyEntry>, Task> onNewEntries)
    {
        var watcher = new FileSystemWatcher(DropFolderPath)
        {
            IncludeSubdirectories = false,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite
        };

        FileSystemEventHandler handler = (_, e) =>
        {
            if (e.FullPath.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) ||
                e.FullPath.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) ||
                e.FullPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                _ = Task.Run(async () =>
                {
                    await Task.Delay(350);
                    try
                    {
                        var text = await File.ReadAllTextAsync(e.FullPath);
                        var parsed = ProxyFinder.ParseContent(text, ProxyProtocol.Http, $"drop:{Path.GetFileName(e.FullPath)}");
                        int added = UpsertRange(parsed);
                        if (added > 0) await onNewEntries(parsed);
                    }
                    catch { }
                });
            }
        };

        watcher.Created += handler;
        watcher.Changed += handler;
        watcher.EnableRaisingEvents = true;
        return watcher;
    }

    public bool Remove(string id)
    {
        bool removed = _proxies.TryRemove(id, out _);
        if (removed)
        {
            Save();
            PoolChanged?.Invoke();
        }
        return removed;
    }

    public int RemoveDead()
    {
        var deadIds = _proxies.Values.Where(p => !p.IsAlive && p.LastCheckedUtc != null && !p.Pinned).Select(p => p.Id).ToList();
        int count = 0;
        foreach (var id in deadIds)
        {
            if (_proxies.TryRemove(id, out _)) count++;
        }
        if (count > 0)
        {
            Save();
            PoolChanged?.Invoke();
        }
        return count;
    }

    public void RecordRouterOutcome(string proxyId, bool success, int latencyMs, string? error = null, long bytesTransferred = 0)
    {
        if (!_proxies.TryGetValue(proxyId, out var p)) return;

        if (success)
        {
            p.IsAlive = true;
            p.SuccessCount++;
            p.ConsecutiveFails = 0;
            p.IsQuarantined = false;
            p.QuarantinedAtUtc = null;
            p.LastSuccessUtc = DateTime.UtcNow;
            if (bytesTransferred > 0)
                p.TotalBytesTransferred += bytesTransferred;
            if (latencyMs > 0)
            {
                p.LatencyMs = p.LatencyMs == 0 ? latencyMs : (int)(p.LatencyMs * 0.6 + latencyMs * 0.4);
                if (p.MinLatencyMs == 0 || latencyMs < p.MinLatencyMs) p.MinLatencyMs = latencyMs;
                if (latencyMs > p.MaxLatencyMs) p.MaxLatencyMs = latencyMs;
            }
            p.LastError = "";
        }
        else
        {
            p.FailCount++;
            p.ConsecutiveFails++;
            p.LastError = error ?? "Route failed";
            if (p.ConsecutiveFails >= Settings.QuarantineAfterFails)
            {
                if (!p.IsQuarantined)
                    p.QuarantinedAtUtc = DateTime.UtcNow;
                p.IsQuarantined = true;
                p.IsAlive = false;
            }
        }
        p.LastCheckedUtc = DateTime.UtcNow;
        if (p.IsAlive && !p.EverWorked)
        {
            p.EverWorked = true;
            RecordPortStat(p.Port, isNewProxy: false, becameWorking: true,
                aliveLatencyMs: p.LatencyMs > 0 ? p.LatencyMs : 0,
                aliveScore: p.Score > 0 ? p.Score : 0);
        }
        if (!string.IsNullOrWhiteSpace(p.Source))
            UpdateSourceLastTested(p.Source, p.LastCheckedUtc.Value);
        ApplyTierRules(p);
        p.RecalculateScore();
        ScheduleSave();
        PoolChanged?.Invoke();
    }

    public int EmptyTrash()
    {
        var ids = _proxies.Values.Where(p => p.Tier == PoolTier.Trash && !p.Pinned).Select(p => p.Id).ToList();
        int count = 0;
        foreach (var id in ids)
        {
            if (_proxies.TryRemove(id, out _)) count++;
        }
        if (count > 0)
        {
            Save();
            PoolChanged?.Invoke();
        }
        return count;
    }

    public bool RestoreFromTrash(string id)
    {
        if (!_proxies.TryGetValue(id, out var p)) return false;
        p.Tier = PoolTier.Discovered;
        p.ConsecutiveFails = 0;
        p.IsQuarantined = false;
        p.QuarantinedAtUtc = null;
        p.TrashedAtUtc = null;
        ScheduleSave();
        PoolChanged?.Invoke();
        return true;
    }

    public bool BanToTrash(string id)
    {
        if (!_proxies.TryGetValue(id, out var p)) return false;
        p.IsAlive = false;
        p.Pinned = false;
        p.Tier = PoolTier.Trash;
        p.TrashedAtUtc = DateTime.UtcNow;
        p.LastError = "Manually banned";
        p.RecalculateScore();
        ScheduleSave();
        PoolChanged?.Invoke();
        return true;
    }

    public bool ToggleBlacklist(string id)
    {
        if (!_proxies.TryGetValue(id, out var p)) return false;
        p.IsBlacklisted = !p.IsBlacklisted;
        if (p.IsBlacklisted)
        {
            if (!p.Tags.Any(t => t.Equals("blacklisted", StringComparison.OrdinalIgnoreCase)))
                p.Tags.Add("blacklisted");
        }
        else
        {
            p.Tags.RemoveAll(t => t.Equals("blacklisted", StringComparison.OrdinalIgnoreCase));
        }
        ScheduleSave();
        PoolChanged?.Invoke();
        return true;
    }

    public void RecordTelemetrySnapshot(double successRate)
    {
        var all = _proxies.Values.ToList();
        var working = all.Where(p => p.Tier == PoolTier.Working && p.IsAlive && !p.IsQuarantined).ToList();
        TelemetryHistory.Enqueue(new TelemetryPoint
        {
            TimestampUtc = DateTime.UtcNow,
            WorkingCount = working.Count,
            DiscoveredCount = all.Count(p => p.Tier == PoolTier.Discovered),
            TrashCount = all.Count(p => p.Tier == PoolTier.Trash),
            AvgLatencyMs = working.Count > 0 ? (int)working.Average(p => p.LatencyMs) : 0,
            SuccessRatePercent = successRate
        });
        while (TelemetryHistory.Count > 60) TelemetryHistory.TryDequeue(out _);
    }

    public string ExportFormatted(string format, string? tier = "working", string? country = null, string? ipType = null, string? tag = null)
    {
        var seq = _proxies.Values.AsEnumerable();
        if (string.Equals(tier, "discovered", StringComparison.OrdinalIgnoreCase))
            seq = seq.Where(p => p.Tier == PoolTier.Discovered);
        else if (string.Equals(tier, "trash", StringComparison.OrdinalIgnoreCase))
            seq = seq.Where(p => p.Tier == PoolTier.Trash);
        else if (!string.Equals(tier, "all", StringComparison.OrdinalIgnoreCase))
            seq = seq.Where(p => p.Tier == PoolTier.Working && p.IsAlive && !p.IsQuarantined && p.ConsecutiveFails == 0);

        if (!string.IsNullOrWhiteSpace(country))
            seq = seq.Where(p => p.CountryCode.Equals(country, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(ipType) && Enum.TryParse<ProxyIpType>(ipType, true, out var ipt))
            seq = seq.Where(p => p.IpType == ipt);
        if (!string.IsNullOrWhiteSpace(tag))
            seq = seq.Where(p => p.Tags.Any(t => t.Equals(tag.Trim(), StringComparison.OrdinalIgnoreCase)));

        var list = seq.OrderByDescending(p => p.Score).ThenBy(p => p.LatencyMs).ToList();
        return FormatEntries(list, format);
    }

    public IReadOnlyList<ProxyEntry> FilterForPublish(IEnumerable<ProxyEntry> entries, SyncPublisherConfig cfg)
    {
        var seq = entries;
        bool exclMitm = cfg.FilterLevel switch
        {
            PublishFilterLevel.CleanStandard or PublishFilterLevel.StrictHighTrust => true,
            PublishFilterLevel.Custom => cfg.ExcludeMitm,
            _ => false
        };
        bool exclBl = cfg.FilterLevel switch
        {
            PublishFilterLevel.CleanStandard or PublishFilterLevel.StrictHighTrust => true,
            PublishFilterLevel.Custom => cfg.ExcludeBlacklisted,
            _ => false
        };
        double minScore = cfg.FilterLevel switch
        {
            PublishFilterLevel.CleanStandard => 40,
            PublishFilterLevel.StrictHighTrust => 70,
            PublishFilterLevel.Custom => cfg.MinScore,
            _ => 0
        };

        if (exclMitm)
            seq = seq.Where(p => p.TlsVerified != false && !p.Tags.Any(t => t.Equals("tls_mitm", StringComparison.OrdinalIgnoreCase)));
        if (exclBl)
            seq = seq.Where(p => !p.IsBlacklisted);
        if (minScore > 0)
            seq = seq.Where(p => p.Score >= minScore);

        return seq.OrderByDescending(p => p.Score).ThenBy(p => p.LatencyMs).ToList();
    }

    public string FormatEntries(IEnumerable<ProxyEntry> entries, string? format)
    {
        var list = entries.ToList();

        switch ((format ?? "uri").ToLowerInvariant())
        {
            case "ipport":
            case "txt":
                return string.Join(Environment.NewLine, list.Select(p => p.Address));
            case "uri":
                return string.Join(Environment.NewLine, list.Select(p => p.UriString));
            case "csv":
                var csv = new System.Text.StringBuilder("Address,Protocol,IpType,Country,LatencyMs,Score,Uptime,Tags,Uri\n");
                foreach (var p in list)
                    csv.AppendLine($"{p.Address},{p.Protocol},{p.IpType},{p.CountryCode},{p.LatencyMs},{p.Score},{p.UptimePercent},\"{string.Join(";", p.Tags)}\",{p.UriString}");
                return csv.ToString();
            case "json":
                return JsonSerializer.Serialize(list, new JsonSerializerOptions { WriteIndented = true });
            case "switchyomega":
                return string.Join(Environment.NewLine, list.Select(p => $"{p.Protocol.ToString().ToUpperInvariant()} {p.Host}:{p.Port}"));
            case "proxifier":
                var px = new System.Text.StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ProxifierProfile><ProxyList>\n");
                int idx = 100;
                foreach (var p in list.Take(50))
                    px.AppendLine($"  <Proxy id=\"{idx++}\" type=\"{(p.Protocol == ProxyProtocol.Socks5 ? "SOCKS5" : p.Protocol == ProxyProtocol.Socks4 ? "SOCKS4" : "HTTPS")}\"><Address>{p.Host}</Address><Port>{p.Port}</Port></Proxy>");
                px.AppendLine("</ProxyList></ProxifierProfile>");
                return px.ToString();
            default:
                return string.Join(Environment.NewLine, list.Select(p => p.UriString));
        }
    }

    public bool AddTag(string id, string tag)
    {
        if (string.IsNullOrWhiteSpace(tag) || !_proxies.TryGetValue(id, out var p)) return false;
        var clean = tag.Trim().ToLowerInvariant();
        if (p.Tags.Any(t => t.Equals(clean, StringComparison.OrdinalIgnoreCase))) return false;
        p.Tags.Add(clean);
        ScheduleSave();
        PoolChanged?.Invoke();
        return true;
    }

    public bool RemoveTag(string id, string tag)
    {
        if (string.IsNullOrWhiteSpace(tag) || !_proxies.TryGetValue(id, out var p)) return false;
        int removed = p.Tags.RemoveAll(t => t.Equals(tag.Trim(), StringComparison.OrdinalIgnoreCase));
        if (removed > 0)
        {
            ScheduleSave();
            PoolChanged?.Invoke();
        }
        return removed > 0;
    }

    public List<ProxyEntry> GetQuarantinedForRecovery()
    {
        int mins = Math.Max(1, Settings.QuarantineRecoverMinutes);
        var cutoff = DateTime.UtcNow.AddMinutes(-mins);
        return _proxies.Values
            .Where(p => p.IsQuarantined && (p.QuarantinedAtUtc ?? p.LastCheckedUtc ?? p.AddedUtc) <= cutoff)
            .ToList();
    }

    public int PruneExpiredDead()
    {
        int hours = Settings.DeadRetentionHours;
        if (hours <= 0) return 0;
        var cutoff = DateTime.UtcNow.AddHours(-hours);
        var expiredIds = _proxies.Values
            .Where(p => !p.IsAlive && !p.Pinned && p.LastCheckedUtc.HasValue && p.LastCheckedUtc.Value <= cutoff)
            .Select(p => p.Id)
            .ToList();
        int count = 0;
        foreach (var id in expiredIds)
        {
            if (_proxies.TryRemove(id, out _)) count++;
        }
        if (count > 0)
        {
            ScheduleSave();
            PoolChanged?.Invoke();
        }
        return count;
    }

    public string ExportBackupJson()
    {
        var state = new ProxyPoolState
        {
            Proxies = _proxies.Values.ToList(),
            Sources = Sources,
            Router = Router,
            Settings = Settings,
            Emulation = Emulation
        };
        return JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true });
    }

    public (int AddedProxies, int MergedSources) ImportBackupJson(string json, bool merge = true)
    {
        var state = JsonSerializer.Deserialize<ProxyPoolState>(json)
            ?? throw new InvalidDataException("Invalid backup JSON");

        int addedProxies = 0;
        int mergedSources = 0;

        if (!merge)
        {
            _proxies.Clear();
            Sources = state.Sources.Count > 0 ? state.Sources : Sources;
            if (state.Router != null) Router = state.Router;
            if (state.Settings != null) Settings = state.Settings;
            if (state.Emulation != null) Emulation = state.Emulation;
            foreach (var p in state.Proxies)
            {
                _proxies[p.Id] = p;
                addedProxies++;
            }
            mergedSources = Sources.Count;
        }
        else
        {
            addedProxies = UpsertRange(state.Proxies, preserveStats: false);
            foreach (var s in state.Sources)
            {
                if (!Sources.Any(x => x.Url.Equals(s.Url, StringComparison.OrdinalIgnoreCase)))
                {
                    Sources.Add(s);
                    mergedSources++;
                }
            }
        }

        Save();
        PoolChanged?.Invoke();
        return (addedProxies, mergedSources);
    }

    public (bool UseDirect, ProxyEntry? Selected) SelectProxyForTarget(
        string targetHost,
        HashSet<string>? excludeIds = null,
        ProxyProtocol? requiredProtocol = null,
        string? requiredCountryCode = null,
        string? sessionKey = null,
        string? requiredTag = null,
        ProxyIpType? requiredIpType = null)
    {
        // 1. Evaluate routing rules
        var matchedRule = Router.Rules
            .Where(r => r.Enabled)
            .FirstOrDefault(r => WildcardMatch(targetHost, r.DomainPattern));

        if (matchedRule != null && matchedRule.Direct && string.IsNullOrEmpty(requiredCountryCode) && string.IsNullOrEmpty(requiredTag))
            return (true, null);

        var candidates = _proxies.Values
            .Where(p => p.Tier == PoolTier.Working && p.IsAlive && !p.IsQuarantined && p.ConsecutiveFails == 0)
            .Where(p => excludeIds == null || !excludeIds.Contains(p.Id))
            .AsEnumerable();

        if (Settings.MaxAllowedLatencyMs > 0)
            candidates = candidates.Where(p => p.LatencyMs <= 0 || p.LatencyMs <= Settings.MaxAllowedLatencyMs);
        if (Settings.ExcludeTlsMitm)
            candidates = candidates.Where(p => p.TlsVerified != false && !p.Tags.Any(t => t.Equals("tls_mitm", StringComparison.OrdinalIgnoreCase)));
        if (Settings.RequireCfOkInRouter)
            candidates = candidates.Where(p => p.Tags.Any(t => t.Equals("cf_ok", StringComparison.OrdinalIgnoreCase)));
        if (Settings.RequireGoogleOkInRouter)
            candidates = candidates.Where(p => p.Tags.Any(t => t.Equals("google_ok", StringComparison.OrdinalIgnoreCase)));
        if (Settings.ExcludeBlacklistedInRouter)
            candidates = candidates.Where(p => !p.IsBlacklisted && !p.Tags.Any(t => t.Equals("blacklisted", StringComparison.OrdinalIgnoreCase)));
        if (Settings.MinProxyScoreInRouter > 0)
            candidates = candidates.Where(p => p.Score >= Settings.MinProxyScoreInRouter);
        if (Settings.MaxProxyScoreInRouter > 0)
            candidates = candidates.Where(p => p.Score <= Settings.MaxProxyScoreInRouter);

        if (requiredProtocol.HasValue)
            candidates = candidates.Where(p => p.Protocol == requiredProtocol.Value);

        if (!string.IsNullOrWhiteSpace(requiredCountryCode))
            candidates = candidates.Where(p => p.CountryCode.Equals(requiredCountryCode, StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(requiredTag))
            candidates = candidates.Where(p => p.Tags.Any(t => t.Equals(requiredTag, StringComparison.OrdinalIgnoreCase)));

        if (requiredIpType.HasValue && requiredIpType.Value != ProxyIpType.Unknown)
            candidates = candidates.Where(p => p.IpType == requiredIpType.Value);

        if (matchedRule != null)
        {
            if (string.IsNullOrWhiteSpace(requiredCountryCode) && !string.IsNullOrWhiteSpace(matchedRule.CountryCode))
                candidates = candidates.Where(p => p.CountryCode.Equals(matchedRule.CountryCode, StringComparison.OrdinalIgnoreCase));
            if (!requiredProtocol.HasValue && matchedRule.Protocol.HasValue)
                candidates = candidates.Where(p => p.Protocol == matchedRule.Protocol.Value);
            if (matchedRule.MinAnonymity != AnonymityLevel.Unknown)
                candidates = candidates.Where(p => p.Anonymity >= matchedRule.MinAnonymity);
            if (string.IsNullOrWhiteSpace(requiredTag) && !string.IsNullOrWhiteSpace(matchedRule.RequiredTag))
                candidates = candidates.Where(p => p.Tags.Any(t => t.Equals(matchedRule.RequiredTag, StringComparison.OrdinalIgnoreCase)));
            if (!requiredIpType.HasValue && matchedRule.RequiredIpType.HasValue && matchedRule.RequiredIpType.Value != ProxyIpType.Unknown)
                candidates = candidates.Where(p => p.IpType == matchedRule.RequiredIpType.Value);
        }

        var list = candidates.ToList();
        if (list.Count == 0)
            return (false, null);

        // 2. Sticky session check (explicit session-id from commercial auth syntax or StickyDomain strategy)
        string? effectiveStickyKey = !string.IsNullOrWhiteSpace(sessionKey)
            ? $"sess:{sessionKey}"
            : (Router.Strategy == RotationStrategy.StickyDomain && !string.IsNullOrWhiteSpace(targetHost) ? targetHost : null);

        if (!string.IsNullOrEmpty(effectiveStickyKey))
        {
            if (_stickyMap.TryGetValue(effectiveStickyKey, out var sticky) && sticky.ExpiresUtc > DateTime.UtcNow)
            {
                var found = list.FirstOrDefault(p => p.Id.Equals(sticky.ProxyId, StringComparison.OrdinalIgnoreCase));
                if (found != null)
                    return (false, found);
            }
        }

        ProxyEntry chosen = Router.Strategy switch
        {
            RotationStrategy.LeastLatency => list.OrderBy(p => p.LatencyMs <= 0 ? 99999 : p.LatencyMs).First(),
            RotationStrategy.RoundRobin => list[Math.Abs(Interlocked.Increment(ref _roundRobinIndex)) % list.Count],
            RotationStrategy.RandomWeighted => PickWeightedRandom(list),
            _ => list.OrderByDescending(p => p.Pinned).ThenByDescending(p => p.Score).ThenBy(p => p.LatencyMs).First()
        };

        if (!string.IsNullOrEmpty(effectiveStickyKey))
        {
            _stickyMap[effectiveStickyKey] = (chosen.Id, DateTime.UtcNow.AddSeconds(Math.Max(10, Router.StickySeconds)));
        }

        return (false, chosen);
    }

    /// <summary>
    /// Diagnoses why <see cref="SelectProxyForTarget"/> could not find an upstream proxy,
    /// returning a human-readable explanation if filters/pool state eliminate all candidates, or null if candidates exist.
    /// </summary>
    public string? ExplainNoRouterProxy(
        string? targetHost = null,
        string? requiredCountryCode = null,
        string? requiredTag = null,
        ProxyIpType? requiredIpType = null)
    {
        var baseList = _proxies.Values
            .Where(p => p.Tier == PoolTier.Working && p.IsAlive && !p.IsQuarantined && p.ConsecutiveFails == 0)
            .ToList();

        if (baseList.Count == 0)
            return "Router has no available upstream proxies: 0 alive, non-quarantined working proxies in pool.";

        var reasons = new List<string>();
        IEnumerable<ProxyEntry> cur = baseList;

        void CheckFilter(bool enabled, Func<ProxyEntry, bool> predicate, string label)
        {
            if (!enabled) return;
            var next = cur.Where(predicate).ToList();
            if (next.Count == 0 && cur.Any())
                reasons.Add(label);
            cur = next;
        }

        CheckFilter(Settings.MaxAllowedLatencyMs > 0, p => p.LatencyMs <= 0 || p.LatencyMs <= Settings.MaxAllowedLatencyMs,
            $"MaxAllowedLatencyMs <= {Settings.MaxAllowedLatencyMs}ms");
        CheckFilter(Settings.ExcludeTlsMitm, p => p.TlsVerified != false && !p.Tags.Any(t => t.Equals("tls_mitm", StringComparison.OrdinalIgnoreCase)),
            "ExcludeTlsMitm=true");
        CheckFilter(Settings.RequireCfOkInRouter, p => p.Tags.Any(t => t.Equals("cf_ok", StringComparison.OrdinalIgnoreCase)),
            "RequireCfOkInRouter=true (0 proxies have 'cf_ok' tag; run Benchmark or disable this filter)");
        CheckFilter(Settings.RequireGoogleOkInRouter, p => p.Tags.Any(t => t.Equals("google_ok", StringComparison.OrdinalIgnoreCase)),
            "RequireGoogleOkInRouter=true (0 proxies have 'google_ok' tag; run Benchmark or disable this filter)");
        CheckFilter(Settings.ExcludeBlacklistedInRouter, p => !p.IsBlacklisted && !p.Tags.Any(t => t.Equals("blacklisted", StringComparison.OrdinalIgnoreCase)),
            "ExcludeBlacklistedInRouter=true");
        CheckFilter(Settings.MinProxyScoreInRouter > 0, p => p.Score >= Settings.MinProxyScoreInRouter,
            $"MinProxyScoreInRouter >= {Settings.MinProxyScoreInRouter}");
        CheckFilter(Settings.MaxProxyScoreInRouter > 0, p => p.Score <= Settings.MaxProxyScoreInRouter,
            $"MaxProxyScoreInRouter <= {Settings.MaxProxyScoreInRouter}");

        CheckFilter(!string.IsNullOrWhiteSpace(requiredCountryCode), p => p.CountryCode.Equals(requiredCountryCode!.Trim(), StringComparison.OrdinalIgnoreCase),
            $"Country='{requiredCountryCode}'");
        CheckFilter(!string.IsNullOrWhiteSpace(requiredTag), p => p.Tags.Any(t => t.Equals(requiredTag!.Trim(), StringComparison.OrdinalIgnoreCase)),
            $"Tag='{requiredTag}'");
        CheckFilter(requiredIpType.HasValue && requiredIpType.Value != ProxyIpType.Unknown, p => p.IpType == requiredIpType!.Value,
            $"IpType='{requiredIpType}'");

        if (!string.IsNullOrWhiteSpace(targetHost))
        {
            var matchedRule = Router.Rules.Where(r => r.Enabled).FirstOrDefault(r => WildcardMatch(targetHost, r.DomainPattern));
            if (matchedRule != null && !matchedRule.Direct)
            {
                CheckFilter(string.IsNullOrWhiteSpace(requiredCountryCode) && !string.IsNullOrWhiteSpace(matchedRule.CountryCode),
                    p => p.CountryCode.Equals(matchedRule.CountryCode, StringComparison.OrdinalIgnoreCase),
                    $"Rule({matchedRule.DomainPattern}) Country='{matchedRule.CountryCode}'");
                CheckFilter(matchedRule.Protocol.HasValue, p => p.Protocol == matchedRule.Protocol!.Value,
                    $"Rule({matchedRule.DomainPattern}) Protocol='{matchedRule.Protocol}'");
                CheckFilter(matchedRule.MinAnonymity != AnonymityLevel.Unknown, p => p.Anonymity >= matchedRule.MinAnonymity,
                    $"Rule({matchedRule.DomainPattern}) MinAnonymity>='{matchedRule.MinAnonymity}'");
                CheckFilter(string.IsNullOrWhiteSpace(requiredTag) && !string.IsNullOrWhiteSpace(matchedRule.RequiredTag),
                    p => p.Tags.Any(t => t.Equals(matchedRule.RequiredTag, StringComparison.OrdinalIgnoreCase)),
                    $"Rule({matchedRule.DomainPattern}) Tag='{matchedRule.RequiredTag}'");
                CheckFilter((!requiredIpType.HasValue || requiredIpType.Value == ProxyIpType.Unknown) && matchedRule.RequiredIpType.HasValue && matchedRule.RequiredIpType.Value != ProxyIpType.Unknown,
                    p => p.IpType == matchedRule.RequiredIpType!.Value,
                    $"Rule({matchedRule.DomainPattern}) IpType='{matchedRule.RequiredIpType}'");
            }
        }

        if (cur.Any())
            return null;

        return reasons.Count > 0
            ? $"No working proxy matched active router filters ({baseList.Count} alive in pool, 0 matched): {string.Join("; ", reasons)}."
            : $"No working proxy matched active router filters ({baseList.Count} alive in pool, 0 matched).";
    }

    private static ProxyEntry PickWeightedRandom(List<ProxyEntry> list)
    {
        double totalWeight = list.Sum(p => Math.Max(1, p.Score));
        double r = Random.Shared.NextDouble() * totalWeight;
        double acc = 0;
        foreach (var item in list)
        {
            acc += Math.Max(1, item.Score);
            if (r <= acc) return item;
        }
        return list[0];
    }

    private static bool WildcardMatch(string input, string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern) || pattern == "*") return true;
        var regex = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
        return Regex.IsMatch(input ?? "", regex, RegexOptions.IgnoreCase);
    }
}
