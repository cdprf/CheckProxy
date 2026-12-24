using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows.Forms;
using CheckProxy.Web;

namespace CheckProxy.Core;

public static class TrayRunner
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeConsole();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public static void DetachConsole()
    {
        if (!OperatingSystem.IsWindows()) return;
        try { FreeConsole(); } catch { }
    }

    public static async Task<bool> IsWebUiAliveAsync(int webPort)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromMilliseconds(800) };
            using var resp = await http.GetAsync($"http://127.0.0.1:{webPort}/api/summary");
            return resp.IsSuccessStatusCode || (int)resp.StatusCode == 401;
        }
        catch { return false; }
    }

    public static Task RunTrayCompanionAsync(
        int httpPort,
        int socksPort,
        int webPort,
        CancellationTokenSource cts)
    {
        return RunTrayCoreAsync(null, null, httpPort, socksPort, webPort, cts);
    }

    public static Task RunTrayUiAsync(
        ProxyPool pool,
        WebServerHost web,
        int httpPort,
        int socksPort,
        int webPort,
        CancellationTokenSource cts)
    {
        return RunTrayCoreAsync(pool, web, httpPort, socksPort, webPort, cts);
    }

    private static Task RunTrayCoreAsync(
        ProxyPool? pool,
        WebServerHost? web,
        int httpPort,
        int socksPort,
        int webPort,
        CancellationTokenSource cts)
    {
        bool isCompanion = pool == null || web == null;
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var thread = new Thread(() =>
        {
            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                using var http = isCompanion ? new HttpClient { Timeout = TimeSpan.FromSeconds(3) } : null;
                using var icon = CreateTrayIcon();
                using var menu = new ContextMenuStrip();

                var statusItem = new ToolStripMenuItem(isCompanion ? "CheckProxy Service — Connected" : "CheckProxy — Ready") { Enabled = false };
                var openWebItem = new ToolStripMenuItem("Open Web UI")
                {
                    Font = new Font(menu.Font, FontStyle.Bold)
                };
                var startCheckItem = new ToolStripMenuItem("Start Checking");
                var startupItem = new ToolStripMenuItem("Start with Windows")
                {
                    Checked = StartupManager.IsEnabled()
                };
                var exitItem = new ToolStripMenuItem(isCompanion ? "Exit Tray" : "Exit");

                menu.Items.Add(statusItem);
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add(openWebItem);
                menu.Items.Add(startCheckItem);
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add(startupItem);
                menu.Items.Add(new ToolStripSeparator());
                menu.Items.Add(exitItem);

                var notifyIcon = new NotifyIcon
                {
                    Icon = icon,
                    Visible = true,
                    ContextMenuStrip = menu,
                    Text = TruncateTip($"CheckProxy | HTTP:{httpPort} SOCKS:{socksPort} Web:{webPort}")
                };

                void OpenWebUi()
                {
                    try
                    {
                        Process.Start(new ProcessStartInfo
                        {
                            FileName = $"http://127.0.0.1:{webPort}",
                            UseShellExecute = true
                        });
                    }
                    catch { }
                }

                menu.Opening += (_, _) =>
                {
                    startupItem.Checked = StartupManager.IsEnabled();
                    if (!isCompanion && pool != null && web != null)
                    {
                        int working = pool.GetWorking().Count();
                        int total = pool.GetAll().Count;
                        if (web.IsChecking)
                        {
                            statusItem.Text = $"Checking: {web.CheckedCount}/{web.CheckTotal} (Working: {working})";
                            startCheckItem.Text = $"Checking... ({web.CheckedCount}/{web.CheckTotal})";
                        }
                        else
                        {
                            statusItem.Text = $"CheckProxy — Working: {working} / {total}";
                            startCheckItem.Text = "Start Checking";
                        }
                        notifyIcon.Text = TruncateTip($"CheckProxy ({working} OK) | :{httpPort} / :{webPort}");
                    }
                    else if (http != null)
                    {
                        try
                        {
                            var json = http.GetStringAsync($"http://127.0.0.1:{webPort}/api/summary").GetAwaiter().GetResult();
                            using var doc = JsonDocument.Parse(json);
                            var root = doc.RootElement;
                            int working = root.TryGetProperty("working", out var w) ? w.GetInt32()
                                : (root.TryGetProperty("alive", out var a) ? a.GetInt32() : 0);
                            int total = root.TryGetProperty("total", out var t) ? t.GetInt32() : 0;
                            bool checking = root.TryGetProperty("isChecking", out var ic) && ic.GetBoolean();
                            statusItem.Text = checking
                                ? $"Service Checking... (Working: {working})"
                                : $"Service Running — Working: {working} / {total}";
                            startCheckItem.Text = checking ? "Checking..." : "Start Checking";
                            notifyIcon.Text = TruncateTip($"CheckProxy Service ({working} OK) | :{webPort}");
                        }
                        catch
                        {
                            statusItem.Text = "CheckProxy Service — Active";
                            startCheckItem.Text = "Start Checking";
                        }
                    }
                };

                notifyIcon.MouseDoubleClick += (_, e) =>
                {
                    if (e.Button == MouseButtons.Left) OpenWebUi();
                };

                openWebItem.Click += (_, _) => OpenWebUi();

                startCheckItem.Click += (_, _) =>
                {
                    if (!isCompanion && web != null)
                    {
                        var (started, total) = web.StartCheckAll(onlyUnchecked: false);
                        if (started)
                            notifyIcon.ShowBalloonTip(2500, "CheckProxy", $"Started checking {total} proxies...", ToolTipIcon.Info);
                        else
                            notifyIcon.ShowBalloonTip(2500, "CheckProxy", $"Check already in progress ({web.CheckedCount}/{web.CheckTotal}).", ToolTipIcon.Info);
                    }
                    else if (http != null)
                    {
                        try
                        {
                            var resp = http.PostAsync($"http://127.0.0.1:{webPort}/api/proxies/check-all", null).GetAwaiter().GetResult();
                            if (resp.IsSuccessStatusCode)
                                notifyIcon.ShowBalloonTip(2500, "CheckProxy", "Started checking proxies via service...", ToolTipIcon.Info);
                            else
                                notifyIcon.ShowBalloonTip(2500, "CheckProxy", "Check already in progress.", ToolTipIcon.Info);
                        }
                        catch
                        {
                            notifyIcon.ShowBalloonTip(2500, "CheckProxy", "Could not reach CheckProxy service.", ToolTipIcon.Warning);
                        }
                    }
                };

                startupItem.Click += (_, _) =>
                {
                    bool next = !StartupManager.IsEnabled();
                    if (StartupManager.SetEnabled(next))
                    {
                        startupItem.Checked = StartupManager.IsEnabled();
                        notifyIcon.ShowBalloonTip(
                            2000,
                            "CheckProxy",
                            startupItem.Checked ? "Windows Startup (Tray) enabled." : "Windows Startup disabled.",
                            ToolTipIcon.Info);
                    }
                };

                void ShutdownTray()
                {
                    notifyIcon.Visible = false;
                    notifyIcon.Dispose();
                    cts.Cancel();
                    Application.ExitThread();
                }

                exitItem.Click += (_, _) => ShutdownTray();

                using var reg = cts.Token.Register(() =>
                {
                    try
                    {
                        if (!menu.IsDisposed && menu.IsHandleCreated)
                            menu.BeginInvoke(ShutdownTray);
                        else
                            Application.ExitThread();
                    }
                    catch { }
                });

                var modeLabel = isCompanion ? "Connected to service" : $"Running in tray (HTTP :{httpPort})";
                notifyIcon.ShowBalloonTip(2000, "CheckProxy", $"{modeLabel} — Web UI :{webPort}", ToolTipIcon.Info);
                Application.Run();
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
                return;
            }
            tcs.TrySetResult();
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = false;
        thread.Start();

        return tcs.Task;
    }

    private static string TruncateTip(string text) => text.Length <= 63 ? text : text[..63];

    private static Icon CreateTrayIcon()
    {
        try
        {
            var asm = typeof(TrayRunner).Assembly;
            var resName = asm.GetManifestResourceNames()
                .FirstOrDefault(n => n.EndsWith("app.ico", StringComparison.OrdinalIgnoreCase));
            if (resName != null)
            {
                using var stream = asm.GetManifestResourceStream(resName);
                if (stream != null)
                    return new Icon(stream, 32, 32);
            }
        }
        catch { }

        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            using var bgBrush = new SolidBrush(Color.FromArgb(15, 23, 42)); // #0f172a
            using var borderPen = new Pen(Color.FromArgb(56, 189, 248), 2f); // #38bdf8
            g.FillEllipse(bgBrush, 2, 2, 28, 28);
            g.DrawEllipse(borderPen, 2, 2, 28, 28);

            // Network / Proxy node triangles & dots
            using var linkPen = new Pen(Color.FromArgb(34, 197, 94), 2.2f); // #22c55e
            g.DrawLine(linkPen, 10, 16, 21, 10);
            g.DrawLine(linkPen, 10, 16, 21, 22);
            g.DrawLine(linkPen, 21, 10, 21, 22);

            using var nodeBrush = new SolidBrush(Color.FromArgb(74, 222, 128)); // #4ade80
            g.FillEllipse(nodeBrush, 7, 13, 6, 6);
            g.FillEllipse(nodeBrush, 18, 7, 6, 6);
            g.FillEllipse(nodeBrush, 18, 19, 6, 6);
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var temp = Icon.FromHandle(hIcon);
            return (Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }
}
