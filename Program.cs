using System.CommandLine;
using System.Diagnostics;
using CheckProxy.Core;
using CheckProxy.Web;
using Spectre.Console;
using Panel = Spectre.Console.Panel;

namespace CheckProxy;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        var root = new RootCommand("CheckProxy v2.0 — Proxy Finder, Pool, Checker, HTTP/SOCKS5 Router & Web UI");

        // 1. check command
        var proxyArg = new Argument<string?>("proxy", () => null, "Single proxy (e.g. 1.2.3.4:8080 or socks5://1.2.3.4:1080)");
        var fileOpt = new Option<FileInfo?>("--file", "File containing proxy list (one per line)");
        var timeoutOpt = new Option<int>("--timeout", () => 5000, "Timeout in ms");
        var concOpt = new Option<int>("--concurrency", () => 40, "Concurrent checks");
        var testUrlOpt = new Option<string?>("--url", () => null, "Custom target URL to verify proxy against");
        var checkCmd = new Command("check", "Check a single proxy or a file list")
        {
            proxyArg, fileOpt, timeoutOpt, concOpt, testUrlOpt
        };
        checkCmd.SetHandler(async (proxy, file, timeout, conc, url) =>
        {
            if (!string.IsNullOrWhiteSpace(proxy))
                await RunSingleCheckAsync(proxy, timeout, url);
            else if (file != null)
                await RunFileCheckAsync(file, timeout, conc, url);
            else
                AnsiConsole.MarkupLine("[red]Provide a proxy address or --file <path>.[/]");
        }, proxyArg, fileOpt, timeoutOpt, concOpt, testUrlOpt);

        // 2. find command
        var autoCheckOpt = new Option<bool>("--check", () => false, "Automatically check newly discovered proxies");
        var findCmd = new Command("find", "Discover proxies from configured sources and save to Pool") { autoCheckOpt };
        findCmd.SetHandler(async (autoCheck) =>
        {
            var pool = new ProxyPool();
            var found = await AnsiConsole.Status().StartAsync("Fetching proxy sources...", async _ =>
                await ProxyFinder.FetchFromSourcesAsync(pool.Sources));
            int added = pool.UpsertRange(found);
            AnsiConsole.MarkupLine($"[green]Fetched {found.Count} proxies, added {added} new entries to pool.[/]");

            if (autoCheck && added > 0)
            {
                var checker = new ProxyCheckerService();
                var uncheckedItems = pool.GetAll().Where(p => p.LastCheckedUtc == null).ToList();
                await RunProgressCheckAsync(pool, checker, uncheckedItems);
            }
        }, autoCheckOpt);

        // 3. pool command
        var poolCmd = new Command("pool", "Inspect or manage the persistent proxy pool");
        var listSub = new Command("list", "List alive proxies in the pool");
        listSub.SetHandler(() =>
        {
            var pool = new ProxyPool();
            PrintProxyTable(pool.GetAlive().Take(50));
        });
        var cleanSub = new Command("clean", "Remove dead proxies from the pool");
        cleanSub.SetHandler(() =>
        {
            var pool = new ProxyPool();
            int removed = pool.RemoveDead();
            AnsiConsole.MarkupLine($"[yellow]Removed {removed} dead proxies.[/]");
        });
        var checkPoolSub = new Command("check", "Re-check all proxies in the pool");
        checkPoolSub.SetHandler(async () =>
        {
            var pool = new ProxyPool();
            await RunProgressCheckAsync(pool, new ProxyCheckerService(), pool.GetAll().ToList());
        });
        poolCmd.AddCommand(listSub);
        poolCmd.AddCommand(cleanSub);
        poolCmd.AddCommand(checkPoolSub);

        // 4. serve command (Router + Embedded Web UI + Live Console Dashboard)
        var httpPortOpt = new Option<int>("--http", () => 8888, "Local HTTP/HTTPS CONNECT router port");
        var socksPortOpt = new Option<int>("--socks", () => 1080, "Local SOCKS5 router port");
        var webPortOpt = new Option<int>("--web", () => 5050, "Embedded Web UI port");
        var lanOpt = new Option<bool>("--lan", () => false, "Allow LAN access");
        var openOpt = new Option<bool>("--open", () => false, "Open Web UI in default browser");
        var trayOpt = new Option<bool>("--tray", () => false, "Run in Windows System Tray without console window");
        var serveCmd = new Command("serve", "Start HTTP/SOCKS5 Proxy Router, Embedded Web UI, and background monitor")
        {
            httpPortOpt, socksPortOpt, webPortOpt, lanOpt, openOpt, trayOpt
        };
        serveCmd.SetHandler(async (httpPort, socksPort, webPort, allowLan, openBrowser, trayMode) =>
        {
            await RunServeAsync(httpPort, socksPort, webPort, allowLan, openBrowser, trayMode);
        }, httpPortOpt, socksPortOpt, webPortOpt, lanOpt, openOpt, trayOpt);

        // 4b. tray command (Background System Tray mode)
        var trayCmd = new Command("tray", "Run CheckProxy in Windows System Tray (Router + Web UI + Background Monitor)")
        {
            httpPortOpt, socksPortOpt, webPortOpt, lanOpt, openOpt
        };
        trayCmd.SetHandler(async (httpPort, socksPort, webPort, allowLan, openBrowser) =>
        {
            await RunServeAsync(httpPort, socksPort, webPort, allowLan, openBrowser, trayMode: true);
        }, httpPortOpt, socksPortOpt, webPortOpt, lanOpt, openOpt);

        // 5. tui command (Interactive Live Console Dashboard + Router + Web UI)
        var tuiCmd = new Command("tui", "Launch live interactive Console TUI Dashboard with Router & Web UI")
        {
            httpPortOpt, socksPortOpt, webPortOpt, lanOpt
        };
        tuiCmd.SetHandler(async (httpPort, socksPort, webPort, allowLan) =>
        {
            await RunTuiAsync(httpPort, socksPort, webPort, allowLan);
        }, httpPortOpt, socksPortOpt, webPortOpt, lanOpt);

        // 6. sources command (CLI source management)
        var sourcesCmd = new Command("sources", "List, add, or remove proxy finder sources");
        var srcList = new Command("list", "List all configured proxy sources");
        srcList.SetHandler(() =>
        {
            var pool = new ProxyPool();
            var tbl = new Table().Border(TableBorder.Rounded);
            tbl.AddColumn("#"); tbl.AddColumn("Name"); tbl.AddColumn("Proto"); tbl.AddColumn("Enabled"); tbl.AddColumn("URL");
            for (int i = 0; i < pool.Sources.Count; i++)
            {
                var s = pool.Sources[i];
                tbl.AddRow(i.ToString(), s.Name, s.DefaultProtocol.ToString(), s.Enabled ? "[green]Yes[/]" : "[red]No[/]", s.Url);
            }
            AnsiConsole.Write(tbl);
        });
        var srcNameOpt = new Option<string>("--name", () => "Custom", "Source name");
        var srcUrlOpt = new Option<string>("--url", "Source URL") { IsRequired = true };
        var srcProtoOpt = new Option<ProxyProtocol>("--proto", () => ProxyProtocol.Http, "Default protocol");
        var srcAdd = new Command("add", "Add a new proxy source URL") { srcNameOpt, srcUrlOpt, srcProtoOpt };
        srcAdd.SetHandler((name, url, proto) =>
        {
            var pool = new ProxyPool();
            pool.Sources.Add(new ProxySourceConfig { Name = name, Url = url, DefaultProtocol = proto, Enabled = true });
            pool.Save();
            AnsiConsole.MarkupLine($"[green]Added source '{name}' ({proto}). Total: {pool.Sources.Count}[/]");
        }, srcNameOpt, srcUrlOpt, srcProtoOpt);

        var srcIdxArg = new Argument<int>("index", "Source index from `sources list`");
        var srcRm = new Command("remove", "Remove a proxy source by index") { srcIdxArg };
        srcRm.SetHandler((idx) =>
        {
            var pool = new ProxyPool();
            if (idx >= 0 && idx < pool.Sources.Count)
            {
                var removed = pool.Sources[idx].Name;
                pool.Sources.RemoveAt(idx);
                pool.Save();
                AnsiConsole.MarkupLine($"[yellow]Removed source '{removed}'.[/]");
            }
            else AnsiConsole.MarkupLine("[red]Invalid index.[/]");
        }, srcIdxArg);

        sourcesCmd.AddCommand(srcList);
        sourcesCmd.AddCommand(srcAdd);
        sourcesCmd.AddCommand(srcRm);

        // 7. scan command (CIDR / local tunnel discovery)
        var scanCmd = new Command("scan", "Scan a CIDR IP range or discover local Tor/VPN tunnels");
        var cidrOpt = new Option<string?>("--cidr", "CIDR range to scan (e.g. 192.168.1.0/24)");
        var portsOpt = new Option<string>("--ports", () => "8080,3128,1080,8888", "Comma-separated ports");
        var localOpt = new Option<bool>("--local-tunnels", () => false, "Discover local Tor/SSH/Clash/V2Ray tunnels");
        scanCmd.AddOption(cidrOpt);
        scanCmd.AddOption(portsOpt);
        scanCmd.AddOption(localOpt);
        scanCmd.SetHandler(async (cidr, ports, local) =>
        {
            var pool = new ProxyPool();
            if (local)
            {
                var tunnels = await ProxyFinder.DiscoverLocalTunnelsAsync();
                pool.UpsertRange(tunnels, preserveStats: false);
                AnsiConsole.MarkupLine($"[green]Discovered {tunnels.Count} local tunnel(s).[/]");
                PrintProxyTable(tunnels);
            }
            if (!string.IsNullOrWhiteSpace(cidr))
            {
                var portArr = ports.Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .Select(s => int.TryParse(s.Trim(), out int p) ? p : 0).Where(p => p > 0).ToArray();
                var found = await AnsiConsole.Status().StartAsync($"Scanning {cidr}...", async _ =>
                    await ProxyFinder.ScanCidrAsync(cidr, portArr));
                int added = pool.UpsertRange(found);
                AnsiConsole.MarkupLine($"[green]Open ports found: {found.Count} ({added} added to pool).[/]");
            }
        }, cidrOpt, portsOpt, localOpt);

        // Backward compatibility: allow `checkproxy 1.2.3.4:8080` directly on root
        root.AddArgument(proxyArg);
        root.AddOption(fileOpt);
        root.AddOption(timeoutOpt);
        root.SetHandler(async (proxy, file, timeout) =>
        {
            if (!string.IsNullOrWhiteSpace(proxy))
                await RunSingleCheckAsync(proxy, timeout, null);
            else if (file != null)
                await RunFileCheckAsync(file, timeout, 40, null);
            else
                AnsiConsole.MarkupLine("[cyan]CheckProxy v2.1[/] — Run [bold]CheckProxy serve --open[/] (Web UI + Router), [bold]CheckProxy tui[/] (Live Console), or [bold]CheckProxy --help[/].");
        }, proxyArg, fileOpt, timeoutOpt);

        root.AddCommand(checkCmd);
        root.AddCommand(findCmd);
        root.AddCommand(poolCmd);
        root.AddCommand(serveCmd);
        root.AddCommand(trayCmd);
        root.AddCommand(tuiCmd);
        root.AddCommand(sourcesCmd);
        root.AddCommand(scanCmd);

        // 8. status command (Item 21)
        var statusCmd = new Command("status", "Show quick pool and configuration summary");
        statusCmd.SetHandler(() =>
        {
            var pool = new ProxyPool();
            var all = pool.GetAll();
            var alive = pool.GetAlive();
            AnsiConsole.MarkupLine($"[bold cyan]CheckProxy Pool Status[/]");
            AnsiConsole.MarkupLine($"Total: [white]{all.Count}[/] | Alive: [green]{alive.Count}[/] | Quarantined: [yellow]{all.Count(p => p.IsQuarantined)}[/] | Sources: [cyan]{pool.Sources.Count}[/]");
            AnsiConsole.MarkupLine($"Router Ports: HTTP [white]{pool.Router.HttpPort}[/], SOCKS5 [white]{pool.Router.SocksPort}[/] | Startup: {(StartupManager.IsEnabled() ? "[green]Enabled[/]" : "[grey]Disabled[/]")}");
        });
        root.AddCommand(statusCmd);

        // 9. export command (Item 21)
        var expFmtOpt = new Option<string>("--format", () => "txt", "Output format: txt or json");
        var expCountryOpt = new Option<string?>("--country", "Filter by 2-letter country code");
        var expTagOpt = new Option<string?>("--tag", "Filter by tag (e.g. cf_ok)");
        var expOutOpt = new Option<FileInfo?>("--out", "Output file path (prints to stdout if omitted)");
        var exportCmd = new Command("export", "Export alive proxies from the pool") { expFmtOpt, expCountryOpt, expTagOpt, expOutOpt };
        exportCmd.SetHandler((fmt, country, tag, outFile) =>
        {
            var pool = new ProxyPool();
            var seq = pool.GetAlive().AsEnumerable();
            if (!string.IsNullOrWhiteSpace(country))
                seq = seq.Where(p => p.CountryCode.Equals(country, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(tag))
                seq = seq.Where(p => p.Tags.Any(t => t.Equals(tag, StringComparison.OrdinalIgnoreCase)));
            var list = seq.ToList();
            var content = string.Equals(fmt, "json", StringComparison.OrdinalIgnoreCase)
                ? System.Text.Json.JsonSerializer.Serialize(list, new System.Text.Json.JsonSerializerOptions { WriteIndented = true })
                : string.Join(Environment.NewLine, list.Select(p => p.UriString));
            if (outFile != null)
            {
                File.WriteAllText(outFile.FullName, content);
                AnsiConsole.MarkupLine($"[green]Exported {list.Count} proxies to {outFile.FullName}[/]");
            }
            else Console.WriteLine(content);
        }, expFmtOpt, expCountryOpt, expTagOpt, expOutOpt);
        root.AddCommand(exportCmd);

        // 10. benchmark command (Item 21)
        var benchTopOpt = new Option<int>("--top", () => 15, "Number of top alive proxies to benchmark");
        var benchmarkCmd = new Command("benchmark", "Run speedtest, WAF (Cloudflare/Google) & TLS MITM benchmark on top proxies") { benchTopOpt };
        benchmarkCmd.SetHandler(async (top) =>
        {
            var pool = new ProxyPool();
            var checker = new ProxyCheckerService();
            var targets = pool.GetAlive().Take(Math.Clamp(top, 1, 100)).ToList();
            if (targets.Count == 0) { AnsiConsole.MarkupLine("[yellow]No alive proxies in pool.[/]"); return; }
            await AnsiConsole.Status().StartAsync($"Benchmarking top {targets.Count} proxies...", async _ =>
            {
                foreach (var p in targets)
                {
                    await checker.RunQualityBenchmarkAsync(p, Math.Max(pool.Settings.CheckTimeoutMs, 7000));
                    pool.UpsertRange(new[] { p }, preserveStats: false);
                }
            });
            PrintProxyTable(targets);
        }, benchTopOpt);
        root.AddCommand(benchmarkCmd);

        // 11. startup command (Item 23)
        var stEnableOpt = new Option<bool?>("--enable", "Enable (true) or disable (false) Windows startup");
        var startupCmd = new Command("startup", "Check or toggle Windows startup registration") { stEnableOpt };
        startupCmd.SetHandler((enable) =>
        {
            if (enable.HasValue)
            {
                bool ok = StartupManager.SetEnabled(enable.Value);
                AnsiConsole.MarkupLine(ok
                    ? $"[green]Windows Startup is now {(StartupManager.IsEnabled() ? "ENABLED" : "DISABLED")}.[/]"
                    : "[red]Failed to update Windows startup registry.[/]");
            }
            else
            {
                AnsiConsole.MarkupLine($"Windows Startup: {(StartupManager.IsEnabled() ? "[green]ENABLED[/]" : "[yellow]DISABLED[/]")}");
            }
        }, stEnableOpt);
        root.AddCommand(startupCmd);

        // 12. test-route command (Item 24)
        var trUrlArg = new Argument<string>("url", () => "http://httpbin.org/ip", "Target URL to request through local CheckProxy HTTP router");
        var trPortOpt = new Option<int>("--port", () => 8888, "Local HTTP router port");
        var testRouteCmd = new Command("test-route", "Send a test HTTP request through the local running CheckProxy router") { trUrlArg, trPortOpt };
        testRouteCmd.SetHandler(async (url, port) =>
        {
            var sw = Stopwatch.StartNew();
            try
            {
                var handler = new HttpClientHandler { Proxy = new System.Net.WebProxy($"http://127.0.0.1:{port}"), UseProxy = true };
                using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
                var resp = await http.GetAsync(url);
                var body = await resp.Content.ReadAsStringAsync();
                AnsiConsole.MarkupLine($"[green]HTTP {(int)resp.StatusCode}[/] in [cyan]{sw.ElapsedMilliseconds} ms[/]:\n{Markup.Escape(body.Length > 400 ? body[..400] : body)}");
            }
            catch (Exception ex)
            {
                AnsiConsole.MarkupLine($"[red]Route test failed ({sw.ElapsedMilliseconds} ms):[/] {Markup.Escape(ex.Message)}");
            }
        }, trUrlArg, trPortOpt);
        root.AddCommand(testRouteCmd);

        // 13. service command (Windows Service management & SCM host)
        var serviceCmd = new Command("service", "Install, remove, start, stop, or run CheckProxy as a Windows Service");
        var svcInstall = new Command("install", "Install and start CheckProxy as a Windows Service");
        svcInstall.SetHandler(() =>
        {
            var (ok, msg) = WindowsServiceManager.InstallAndStart();
            AnsiConsole.MarkupLine(ok ? $"[green]{Markup.Escape(msg)}[/]" : $"[red]{Markup.Escape(msg)}[/]");
        });
        var svcUninstall = new Command("uninstall", "Stop and uninstall the CheckProxy Windows Service");
        svcUninstall.SetHandler(() =>
        {
            var (ok, msg) = WindowsServiceManager.StopAndUninstall();
            AnsiConsole.MarkupLine(ok ? $"[green]{Markup.Escape(msg)}[/]" : $"[red]{Markup.Escape(msg)}[/]");
        });
        var svcStart = new Command("start", "Start the CheckProxy Windows Service");
        svcStart.SetHandler(() =>
        {
            var (ok, msg) = WindowsServiceManager.Start();
            AnsiConsole.MarkupLine(ok ? $"[green]{Markup.Escape(msg)}[/]" : $"[red]{Markup.Escape(msg)}[/]");
        });
        var svcStop = new Command("stop", "Stop the CheckProxy Windows Service");
        svcStop.SetHandler(() =>
        {
            var (ok, msg) = WindowsServiceManager.Stop();
            AnsiConsole.MarkupLine(ok ? $"[green]{Markup.Escape(msg)}[/]" : $"[red]{Markup.Escape(msg)}[/]");
        });
        var svcStatus = new Command("status", "Check Windows Service status");
        svcStatus.SetHandler(() =>
        {
            var st = WindowsServiceManager.GetStatus();
            var color = st.Running ? "green" : (st.Installed ? "yellow" : "grey");
            AnsiConsole.MarkupLine($"Windows Service ([cyan]{st.ServiceName}[/]): [{color}]{st.State}[/]");
        });
        var svcRun = new Command("run", "Internal entry point used by Windows Service Control Manager (SCM)");
        svcRun.SetHandler(() =>
        {
            var poolCfg = new ProxyPool();
            WindowsServiceHost.Run(WindowsServiceManager.ServiceName, ct =>
                RunServeAsync(poolCfg.Router.HttpPort, poolCfg.Router.SocksPort, 5050, poolCfg.Router.AllowLan,
                    openBrowser: false, trayMode: false, headlessService: true, externalCt: ct));
        });
        serviceCmd.AddCommand(svcInstall);
        serviceCmd.AddCommand(svcUninstall);
        serviceCmd.AddCommand(svcStart);
        serviceCmd.AddCommand(svcStop);
        serviceCmd.AddCommand(svcStatus);
        serviceCmd.AddCommand(svcRun);
        root.AddCommand(serviceCmd);

        return await root.InvokeAsync(args);
    }

    private static async Task RunSingleCheckAsync(string proxyInput, int timeoutMs, string? customUrl = null)
    {
        if (!ProxyFinder.TryParseSingle(proxyInput, ProxyProtocol.Http, "cli", out var candidate))
        {
            AnsiConsole.MarkupLine($"[red]Invalid proxy address:[/] {proxyInput}");
            return;
        }

        var checker = new ProxyCheckerService();
        var info = await checker.CheckAsync(candidate, timeoutMs,
            testUrl: string.IsNullOrWhiteSpace(customUrl) ? "http://httpbin.org/headers" : customUrl,
            detectProtocolIfUnknown: !proxyInput.Contains("://"));

        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("Property");
        table.AddColumn("Value");
        table.AddRow("Address", info.UriString);
        table.AddRow("Alive", info.IsAlive ? "[green]Yes[/]" : $"[red]No[/] ({info.LastError})");
        table.AddRow("Latency", $"{info.LatencyMs} ms");
        table.AddRow("Score", $"{info.Score}");
        table.AddRow("Anonymity", info.Anonymity.ToString());
        table.AddRow("Country", $"{info.CountryCode} {info.Country}".Trim());
        table.AddRow("ASN", info.Asn);
        table.AddRow("Outgoing IP", info.OutgoingIp);
        AnsiConsole.Write(table);
    }

    private static async Task RunFileCheckAsync(FileInfo file, int timeoutMs, int concurrency, string? customUrl = null)
    {
        if (!file.Exists)
        {
            AnsiConsole.MarkupLine($"[red]File not found:[/] {file.FullName}");
            return;
        }

        var text = await File.ReadAllTextAsync(file.FullName);
        var entries = ProxyFinder.ParseText(text, ProxyProtocol.Http, file.Name);
        AnsiConsole.MarkupLine($"[yellow]Parsed {entries.Count} valid proxies from {file.Name}. Checking...[/]");

        var pool = new ProxyPool();
        pool.UpsertRange(entries);
        await RunProgressCheckAsync(pool, new ProxyCheckerService(), entries, timeoutMs, concurrency, customUrl);
    }

    private static async Task RunProgressCheckAsync(
        ProxyPool pool,
        ProxyCheckerService checker,
        List<ProxyEntry> targets,
        int? timeoutOverride = null,
        int? concOverride = null,
        string? urlOverride = null)
    {
        if (targets.Count == 0)
        {
            AnsiConsole.MarkupLine("[yellow]No proxies to check.[/]");
            return;
        }

        int timeout = timeoutOverride ?? pool.Settings.CheckTimeoutMs;
        int conc = concOverride ?? pool.Settings.CheckConcurrency;
        string url = string.IsNullOrWhiteSpace(urlOverride) ? pool.Settings.TestUrl : urlOverride;
        List<ProxyEntry> checkedList = new();

        await AnsiConsole.Progress().StartAsync(async ctx =>
        {
            var task = ctx.AddTask("[cyan]Checking proxies[/]", maxValue: targets.Count);
            checkedList = await checker.CheckBatchAsync(targets, conc, timeout, url, (item, done, _) =>
            {
                task.Value = done;
            });
        });

        pool.UpsertRange(checkedList, preserveStats: false);
        var alive = checkedList.Where(p => p.IsAlive).OrderBy(p => p.LatencyMs).ToList();
        AnsiConsole.MarkupLine($"[green]Done:[/] {alive.Count}/{checkedList.Count} alive.");
        PrintProxyTable(alive.Take(30));
    }

    private static async Task RunServeAsync(
        int httpPort,
        int socksPort,
        int webPort,
        bool allowLan,
        bool openBrowser,
        bool trayMode = false,
        bool headlessService = false,
        CancellationToken externalCt = default)
    {
        if (trayMode)
        {
            Directory.SetCurrentDirectory(AppContext.BaseDirectory);
            TrayRunner.DetachConsole();

            if (await TrayRunner.IsWebUiAliveAsync(webPort))
            {
                using var companionCts = externalCt.CanBeCanceled
                    ? CancellationTokenSource.CreateLinkedTokenSource(externalCt)
                    : new CancellationTokenSource();
                await TrayRunner.RunTrayCompanionAsync(httpPort, socksPort, webPort, companionCts);
                return;
            }
        }

        var pool = new ProxyPool();
        pool.Router.HttpPort = httpPort;
        pool.Router.SocksPort = socksPort;
        pool.Router.AllowLan = allowLan;
        pool.Save();

        var checker = new ProxyCheckerService();
        var router = new ProxyRouter(pool);
        var web = new WebServerHost(pool, checker, router);

        using var cts = externalCt.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(externalCt)
            : new CancellationTokenSource();
        if (!trayMode && !headlessService)
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        router.Start();
        await web.StartAsync(webPort, allowLan, cts.Token);
        using var dropWatcher = pool.StartDropFolderWatcher(async newEntries =>
        {
            var res = await checker.CheckBatchAsync(newEntries, pool.Settings.CheckConcurrency, pool.Settings.CheckTimeoutMs, pool.Settings.TestUrl, null, cts.Token);
            pool.UpsertRange(res, preserveStats: false);
        });

        if (!trayMode && !headlessService)
        {
            var webUrl = $"http://{(allowLan ? "0.0.0.0" : "127.0.0.1")}:{webPort}";
            AnsiConsole.Write(new Panel(
                $"[bold green]CheckProxy v2.0 Platform Running[/]\n" +
                $"• [cyan]Web UI:[/]      {webUrl}\n" +
                $"• [cyan]HTTP Proxy:[/]  127.0.0.1:{httpPort}\n" +
                $"• [cyan]SOCKS5:[/]      127.0.0.1:{socksPort}\n" +
                $"• [cyan]Pool:[/]        {pool.GetAll().Count} total ({pool.GetAlive().Count} alive)\n\n" +
                $"[dim]Press Ctrl+C to stop.[/]")
            { Border = BoxBorder.Rounded, Header = new PanelHeader(" 🌐 CheckProxy Router & Web UI ") });
        }

        if (openBrowser)
        {
            try { Process.Start(new ProcessStartInfo { FileName = $"http://127.0.0.1:{webPort}", UseShellExecute = true }); }
            catch { }
        }

        // 1) Working Pool Monitor: re-checks Working proxies every WorkingCheckIntervalMinutes (default 5 min)
        _ = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromMinutes(Math.Max(1, pool.Settings.WorkingCheckIntervalMinutes)), cts.Token);
                    if (!pool.Settings.WorkingMonitorEnabled) continue;

                    var working = pool.GetWorking().ToList();
                    if (working.Count > 0)
                    {
                        var res = await checker.CheckBatchAsync(working, Math.Clamp(pool.Settings.WorkingCheckConcurrency, 1, 300), pool.Settings.CheckTimeoutMs, pool.Settings.TestUrl, null, cts.Token, pool.Settings.RequireHttpsVerify);
                        pool.UpsertRange(res, preserveStats: false);
                    }

                    // Auto-recover quarantined proxies after QuarantineRecoverMinutes
                    var recoverTargets = pool.GetQuarantinedForRecovery().Take(30).ToList();
                    if (recoverTargets.Count > 0)
                    {
                        var recRes = await checker.CheckBatchAsync(recoverTargets, 15, pool.Settings.CheckTimeoutMs, pool.Settings.TestUrl, null, cts.Token);
                        pool.UpsertRange(recRes, preserveStats: false);
                    }

                    // Smart auto-cleanup of expired dead proxies
                    pool.PruneExpiredDead();
                }
                catch (OperationCanceledException) { break; }
                catch { }
            }
        }, cts.Token);

        // 2) Continuous Auto-Tester (Unchecked first, then Discovered due for retest; controlled by AutoTestEnabled)
        _ = StartContinuousAutoTesterAsync(pool, checker, cts.Token);

        // 3) Continuous Auto-Finder (fetches new proxies from sources; controlled by AutoFindEnabled)
        _ = StartContinuousPoolExpanderAsync(pool, checker, cts.Token);

        // 4) Telemetry Snapshot (every 1m) & Scheduled Export (Madde 4 & 8)
        _ = Task.Run(async () =>
        {
            var lastExport = DateTime.MinValue;
            while (!cts.Token.IsCancellationRequested)
            {
                try
                {
                    var stats = router.GetStats();
                    double sr = 100.0;
                    var srProp = stats.GetType().GetProperty("SuccessRatePercent");
                    if (srProp != null && srProp.GetValue(stats) is double d) sr = d;
                    pool.RecordTelemetrySnapshot(sr);

                    if (pool.Settings.ScheduledExportMinutes > 0 &&
                        (DateTime.UtcNow - lastExport).TotalMinutes >= pool.Settings.ScheduledExportMinutes)
                    {
                        lastExport = DateTime.UtcNow;
                        var outPath = Path.IsPathRooted(pool.Settings.ScheduledExportPath)
                            ? pool.Settings.ScheduledExportPath
                            : Path.Combine(AppContext.BaseDirectory, pool.Settings.ScheduledExportPath);
                        Directory.CreateDirectory(Path.GetDirectoryName(outPath)!);
                        await File.WriteAllTextAsync(outPath, pool.ExportFormatted("uri", "working"), cts.Token);
                    }

                    foreach (var pub in pool.Settings.Publishers.Where(p => p.Enabled && p.IntervalMinutes > 0).ToList())
                    {
                        if (!pub.LastRunUtc.HasValue || (DateTime.UtcNow - pub.LastRunUtc.Value).TotalMinutes >= pub.IntervalMinutes)
                        {
                            var (ok, msg) = await ProxyPublishers.ExecuteAsync(pub, pool, cts.Token);
                            pub.LastRunUtc = DateTime.UtcNow;
                            pub.LastStatus = (ok ? "OK: " : "ERR: ") + msg;
                            pool.ScheduleSave();
                        }
                    }

                    await Task.Delay(TimeSpan.FromMinutes(1), cts.Token);
                }
                catch (OperationCanceledException) { break; }
                catch { }
            }
        }, cts.Token);

        if (!trayMode && !headlessService)
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
        AppDomain.CurrentDomain.ProcessExit += (_, _) => pool.Save();

        if (trayMode && OperatingSystem.IsWindows())
        {
            await TrayRunner.RunTrayUiAsync(pool, web, httpPort, socksPort, webPort, cts);
        }
        else
        {
            try { await Task.Delay(Timeout.Infinite, cts.Token); }
            catch (OperationCanceledException) { }
        }

        pool.Save();
        router.Stop();
        await web.StopAsync();
    }

    private static async Task RunTuiAsync(int httpPort, int socksPort, int webPort, bool allowLan)
    {
        var pool = new ProxyPool();
        pool.Router.HttpPort = httpPort;
        pool.Router.SocksPort = socksPort;
        pool.Router.AllowLan = allowLan;
        pool.Save();

        var checker = new ProxyCheckerService();
        var router = new ProxyRouter(pool);
        var web = new WebServerHost(pool, checker, router);

        using var cts = new CancellationTokenSource();
        router.Start();
        await web.StartAsync(webPort, allowLan, cts.Token);
        using var dropWatcher = pool.StartDropFolderWatcher(async newEntries =>
        {
            var res = await checker.CheckBatchAsync(newEntries, pool.Settings.CheckConcurrency, pool.Settings.CheckTimeoutMs, pool.Settings.TestUrl, null, cts.Token);
            pool.UpsertRange(res, preserveStats: false);
        });
        _ = StartContinuousPoolExpanderAsync(pool, checker, cts.Token);

        string lastAction = "Ready. Keys: [F] Find  [C] Check Unchecked  [K] Clean Dead  [R] Toggle Router  [Q] Quit";

        await AnsiConsole.Live(new Panel("Starting..."))
            .AutoClear(true)
            .StartAsync(async ctx =>
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    if (Console.KeyAvailable)
                    {
                        var key = Console.ReadKey(intercept: true).Key;
                        if (key == ConsoleKey.Q) { cts.Cancel(); break; }
                        else if (key == ConsoleKey.R)
                        {
                            if (router.IsRunning) router.Stop(); else router.Start();
                            lastAction = router.IsRunning ? "Router started." : "Router stopped.";
                        }
                        else if (key == ConsoleKey.K)
                        {
                            int rm = pool.RemoveDead();
                            lastAction = $"Cleaned {rm} dead proxies.";
                        }
                        else if (key == ConsoleKey.F)
                        {
                            lastAction = "Fetching proxy sources...";
                            _ = Task.Run(async () =>
                            {
                                var found = await ProxyFinder.FetchFromSourcesAsync(pool.Sources, cts.Token);
                                int added = pool.UpsertRange(found);
                                lastAction = $"Finder finished: {found.Count} found, {added} new.";
                            }, cts.Token);
                        }
                        else if (key == ConsoleKey.C)
                        {
                            var targets = pool.GetAll().Where(p => p.LastCheckedUtc == null).Take(300).ToList();
                            if (targets.Count == 0) targets = pool.GetAll().Take(150).ToList();
                            lastAction = $"Checking {targets.Count} proxies...";
                            _ = Task.Run(async () =>
                            {
                                await checker.CheckBatchAsync(targets, pool.Settings.CheckConcurrency, pool.Settings.CheckTimeoutMs, pool.Settings.TestUrl,
                                    (item, done, tot) => { pool.UpsertRange(new[] { item }, false); lastAction = $"Checked {done}/{tot}..."; }, cts.Token);
                                lastAction = "Batch check complete.";
                            }, cts.Token);
                        }
                    }

                    var all = pool.GetAll();
                    var alive = pool.GetAlive();
                    var layout = new Table().Border(TableBorder.Rounded).Expand();
                    layout.AddColumn($"[cyan]CheckProxy TUI[/] | Web: [green]http://127.0.0.1:{webPort}[/] | HTTP: [yellow]:{httpPort}[/] | SOCKS5: [yellow]:{socksPort}[/]");

                    var statsLine = $"Pool: [bold]{all.Count}[/] total | [green]{alive.Count} alive[/] | Router: {(router.IsRunning ? "[green]ON[/]" : "[red]OFF[/]")} | [dim]{Markup.Escape(lastAction)}[/]";
                    layout.AddRow(statsLine);

                    var topTable = new Table().Border(TableBorder.Simple).Expand();
                    topTable.AddColumn("Address"); topTable.AddColumn("Proto"); topTable.AddColumn("Latency"); topTable.AddColumn("Score"); topTable.AddColumn("Anonymity"); topTable.AddColumn("Country");
                    foreach (var p in alive.Take(12))
                        topTable.AddRow(p.Address, p.Protocol.ToString(), $"{p.LatencyMs} ms", $"{p.Score}", p.Anonymity.ToString(), $"{p.CountryCode} {p.Country}".Trim());

                    layout.AddRow(topTable);
                    ctx.UpdateTarget(layout);
                    await Task.Delay(500, cts.Token);
                }
            });

        router.Stop();
        await web.StopAsync();
    }

    private static void PrintProxyTable(IEnumerable<ProxyEntry> entries)
    {
        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("Address");
        table.AddColumn("Proto");
        table.AddColumn("Latency");
        table.AddColumn("Score");
        table.AddColumn("Anonymity");
        table.AddColumn("Country");
        table.AddColumn("Outgoing IP");

        foreach (var p in entries)
        {
            table.AddRow(
                p.Address,
                p.Protocol.ToString(),
                $"{p.LatencyMs} ms",
                $"{p.Score}",
                p.Anonymity.ToString(),
                $"{p.CountryCode} {p.Country}".Trim(),
                p.OutgoingIp);
        }

        AnsiConsole.Write(table);
    }

    private static async Task StartContinuousAutoTesterAsync(ProxyPool pool, ProxyCheckerService checker, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (!pool.Settings.AutoTestEnabled)
                {
                    pool.BgIsRunning = false;
                    pool.BgActivity = "Auto-Test Paused";
                    await Task.Delay(2000, ct);
                    continue;
                }

                var uncheckedBatch = pool.GetUnchecked().Take(500).ToList();
                bool isUnchecked = uncheckedBatch.Count > 0;
                var batch = isUnchecked ? uncheckedBatch : pool.GetDiscoveredDueForRetest().Take(500).ToList();

                if (batch.Count == 0)
                {
                    pool.BgIsRunning = false;
                    pool.BgActivity = "Idle";
                    pool.BgDone = 0;
                    pool.BgTotal = 0;
                    await Task.Delay(15000, ct);
                    continue;
                }

                int conc = Math.Clamp(pool.Settings.DiscoveredCheckConcurrency, 1, 300);
                pool.BgIsRunning = true;
                pool.BgDone = 0;
                pool.BgTotal = batch.Count;
                pool.BgConcurrency = conc;
                pool.BgActivity = isUnchecked ? "Testing Unchecked" : "Retesting Discovered";

                var res = await checker.CheckBatchAsync(
                    batch,
                    conc,
                    pool.Settings.CheckTimeoutMs,
                    pool.Settings.TestUrl,
                    (_, done, _) => { pool.BgDone = done; },
                    ct,
                    pool.Settings.RequireHttpsVerify);

                pool.UpsertRange(res, preserveStats: false);
                pool.BgIsRunning = false;

                int newAlive = res.Count(p => p.IsAlive);
                if (newAlive > 0 && !string.IsNullOrWhiteSpace(pool.Settings.WebhookUrl))
                    _ = WebhookNotifier.NotifyAsync(pool.Settings.WebhookUrl, "new_alive_proxies", new { count = newAlive, totalAlive = pool.GetAlive().Count });

                WebhookNotifier.TryNotifyLowPool(pool);
            }
            catch (OperationCanceledException) { break; }
            catch { pool.BgIsRunning = false; await Task.Delay(5000, ct); }
        }
    }

    private static async Task StartContinuousPoolExpanderAsync(ProxyPool pool, ProxyCheckerService checker, CancellationToken ct)
    {
        bool firstRun = true;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (!firstRun)
                {
                    int mins = pool.Settings.AutoFindIntervalMinutes;
                    if (mins <= 0) mins = 5;
                    await Task.Delay(TimeSpan.FromMinutes(mins), ct);
                }
                firstRun = false;

                if (!pool.Settings.AutoFindEnabled || pool.Settings.AutoFindIntervalMinutes <= 0)
                    continue;

                var found = await ProxyFinder.FetchFromSourcesAsync(pool.Sources, ct);
                pool.UpsertRange(found);
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }
}
