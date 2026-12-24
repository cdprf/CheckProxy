using System.Net.Http.Json;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace CheckProxy.Core;

public static class WebhookNotifier
{
    private static readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(5) };
    private static DateTime _lastLowPoolSent = DateTime.MinValue;

    public static async Task NotifyAsync(string? webhookUrl, string eventName, object payload)
    {
        if (string.IsNullOrWhiteSpace(webhookUrl)) return;
        try
        {
            await _http.PostAsJsonAsync(webhookUrl.Trim(), new
            {
                @event = eventName,
                timestampUtc = DateTime.UtcNow,
                data = payload
            });
        }
        catch { }
    }

    public static void TryNotifyLowPool(ProxyPool pool)
    {
        if (string.IsNullOrWhiteSpace(pool.Settings.WebhookUrl)) return;
        if ((DateTime.UtcNow - _lastLowPoolSent).TotalMinutes < 15) return;
        int alive = pool.GetAlive().Count;
        if (alive < 5)
        {
            _lastLowPoolSent = DateTime.UtcNow;
            _ = NotifyAsync(pool.Settings.WebhookUrl, "pool_low", new { aliveCount = alive });
        }
    }
}

public static class StartupManager
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "CheckProxy-Router";

    public static bool IsEnabled()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, false);
            return key?.GetValue(ValueName) is string s && !string.IsNullOrWhiteSpace(s);
        }
        catch { return false; }
    }

    public static bool SetEnabled(bool enable)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, true)
                ?? Registry.CurrentUser.CreateSubKey(RunKeyPath, true);
            if (key == null) return false;

            if (enable)
            {
                var exe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "CheckProxy.exe");
                key.SetValue(ValueName, $"\"{exe}\" tray");
            }
            else
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
            }
            return true;
        }
        catch { return false; }
    }
}

public record WindowsServiceStatus(bool Installed, bool Running, string State, string ServiceName);

public static class WindowsServiceManager
{
    public const string ServiceName = "CheckProxyService";
    public const string DisplayName = "CheckProxy Proxy Router & Checker";

    public static WindowsServiceStatus GetStatus()
    {
        if (!OperatingSystem.IsWindows())
            return new WindowsServiceStatus(false, false, "Unsupported", ServiceName);

        var (code, output) = RunSc($"query \"{ServiceName}\"");
        if (code == 1060 || output.Contains("1060", StringComparison.OrdinalIgnoreCase))
            return new WindowsServiceStatus(false, false, "NotInstalled", ServiceName);

        if (output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase))
            return new WindowsServiceStatus(true, true, "Running", ServiceName);
        if (output.Contains("START_PENDING", StringComparison.OrdinalIgnoreCase))
            return new WindowsServiceStatus(true, true, "StartPending", ServiceName);
        if (output.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase))
            return new WindowsServiceStatus(true, false, "StopPending", ServiceName);
        if (output.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
            return new WindowsServiceStatus(true, false, "Stopped", ServiceName);

        return new WindowsServiceStatus(code == 0, false, code == 0 ? "Unknown" : "NotInstalled", ServiceName);
    }

    public static (bool Ok, string Message) InstallAndStart(bool elevateIfNeeded = true)
    {
        if (!OperatingSystem.IsWindows()) return (false, "Windows only");

        var exe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "CheckProxy.exe");
        var binPath = $"\\\"{exe}\\\" service run";
        var status = GetStatus();

        var commands = new List<string>();
        if (!status.Installed)
        {
            commands.Add($"sc create \"{ServiceName}\" binPath= \"{binPath}\" start= auto DisplayName= \"{DisplayName}\"");
            commands.Add($"sc description \"{ServiceName}\" \"CheckProxy HTTP/SOCKS5 Proxy Router, Pool Checker & Embedded Web UI.\"");
        }
        else
        {
            commands.Add($"sc config \"{ServiceName}\" binPath= \"{binPath}\" start= auto DisplayName= \"{DisplayName}\"");
        }
        if (!status.Running)
            commands.Add($"sc start \"{ServiceName}\"");

        var (ok, msg) = RunAdminBatch(commands, elevateIfNeeded);
        if (!ok) return (false, msg);

        var after = GetStatus();
        return (after.Installed, after.Running ? "Service installed and started" : $"Service installed ({after.State})");
    }

    public static (bool Ok, string Message) StopAndUninstall(bool elevateIfNeeded = true)
    {
        if (!OperatingSystem.IsWindows()) return (false, "Windows only");

        var status = GetStatus();
        if (!status.Installed) return (true, "Service is not installed");

        var commands = new List<string>();
        if (status.Running)
            commands.Add($"sc stop \"{ServiceName}\"");
        commands.Add($"sc delete \"{ServiceName}\"");

        var (ok, msg) = RunAdminBatch(commands, elevateIfNeeded);
        return ok ? (true, "Service stopped and removed") : (false, msg);
    }

    public static (bool Ok, string Message) Start(bool elevateIfNeeded = true)
    {
        if (!OperatingSystem.IsWindows()) return (false, "Windows only");
        return RunAdminBatch(new[] { $"sc start \"{ServiceName}\"" }, elevateIfNeeded);
    }

    public static (bool Ok, string Message) Stop(bool elevateIfNeeded = true)
    {
        if (!OperatingSystem.IsWindows()) return (false, "Windows only");
        return RunAdminBatch(new[] { $"sc stop \"{ServiceName}\"" }, elevateIfNeeded);
    }

    private static (bool Ok, string Message) RunAdminBatch(IEnumerable<string> commands, bool elevateIfNeeded)
    {
        var joined = string.Join(" && ", commands);
        var (code, output) = RunCmd(joined, elevated: false);
        if (code == 0) return (true, "OK");

        // Exit code 5 or "Access is denied" / "Erişim engellendi" -> retry with UAC elevation
        if (elevateIfNeeded && (code == 5 || output.Contains("5", StringComparison.OrdinalIgnoreCase)
            || output.Contains("denied", StringComparison.OrdinalIgnoreCase)
            || output.Contains("engellendi", StringComparison.OrdinalIgnoreCase)))
        {
            var (elevCode, elevOut) = RunCmd(joined, elevated: true);
            return elevCode == 0 ? (true, "OK (elevated)") : (false, string.IsNullOrWhiteSpace(elevOut) ? $"Exit code {elevCode}" : elevOut);
        }

        return (false, string.IsNullOrWhiteSpace(output) ? $"Exit code {code}" : output.Trim());
    }

    private static (int Code, string Output) RunSc(string args)
    {
        try
        {
            using var p = new System.Diagnostics.Process();
            p.StartInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            p.Start();
            var stdout = p.StandardOutput.ReadToEnd();
            var stderr = p.StandardError.ReadToEnd();
            p.WaitForExit(10000);
            return (p.ExitCode, stdout + "\n" + stderr);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    private static (int Code, string Output) RunCmd(string cmdLine, bool elevated)
    {
        try
        {
            using var p = new System.Diagnostics.Process();
            p.StartInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c {cmdLine}",
                UseShellExecute = elevated,
                Verb = elevated ? "runas" : "",
                RedirectStandardOutput = !elevated,
                RedirectStandardError = !elevated,
                CreateNoWindow = true,
                WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden
            };
            p.Start();
            var stdout = elevated ? "" : p.StandardOutput.ReadToEnd();
            var stderr = elevated ? "" : p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            return (p.ExitCode, (stdout + "\n" + stderr).Trim());
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }
}
