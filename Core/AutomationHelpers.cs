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
                key.SetValue(ValueName, $"\"{exe}\" serve");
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
