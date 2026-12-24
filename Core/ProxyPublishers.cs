using System.Diagnostics;
using System.Net;
using System.Net.Mail;
using System.Text;
using MySqlConnector;
using Renci.SshNet;

namespace CheckProxy.Core;

public static class ProxyPublishers
{
    private static readonly HttpClient UploadHttp = new() { Timeout = TimeSpan.FromSeconds(20) };

    public static async Task<(bool Success, string Message)> ExecuteAsync(SyncPublisherConfig cfg, ProxyPool pool, CancellationToken ct = default)
    {
        var working = pool.FilterForPublish(pool.GetWorking(), cfg);
        var payload = pool.FormatEntries(working, cfg.ExportFormat);
        try
        {
            return cfg.Type switch
            {
                PublisherType.Ftp => await PublishFtpAsync(cfg, payload, working.Count),
                PublisherType.SshSftp => await PublishSftpAsync(cfg, payload, working.Count, ct),
                PublisherType.NetworkSmb => await PublishSmbAsync(cfg, payload, working.Count, ct),
                PublisherType.EmailSmtp => await PublishEmailAsync(cfg, payload, working.Count, ct),
                PublisherType.WebPost => await PublishWebPostAsync(cfg, payload, working.Count, ct),
                PublisherType.MySql => await PublishMySqlAsync(cfg, working, ct),
                _ => (false, "Unsupported publisher type")
            };
        }
        catch (Exception ex)
        {
            return (false, ex.Message.Length > 180 ? ex.Message[..180] : ex.Message);
        }
    }

    private static async Task<(bool, string)> PublishFtpAsync(SyncPublisherConfig cfg, string payload, int count)
    {
        int port = cfg.Port > 0 ? cfg.Port : 21;
        var path = cfg.RemotePath.TrimStart('/');
        var uri = new Uri($"ftp://{cfg.Host}:{port}/{path}");
#pragma warning disable SYSLIB0014
        var req = (FtpWebRequest)WebRequest.Create(uri);
        req.Method = WebRequestMethods.Ftp.UploadFile;
        req.Credentials = new NetworkCredential(cfg.Username, cfg.Password);
        req.UseBinary = true;
        req.UsePassive = true;
        req.EnableSsl = cfg.UseSsl;
        var bytes = Encoding.UTF8.GetBytes(payload);
        req.ContentLength = bytes.Length;
        using (var rs = await req.GetRequestStreamAsync())
            await rs.WriteAsync(bytes);
        using var resp = (FtpWebResponse)await req.GetResponseAsync();
        return (true, $"FTP uploaded {count} proxies ({resp.StatusDescription?.Trim()})");
#pragma warning restore SYSLIB0014
    }

    private static async Task<(bool, string)> PublishSftpAsync(SyncPublisherConfig cfg, string payload, int count, CancellationToken ct)
    {
        int port = cfg.Port > 0 ? cfg.Port : 22;
        await Task.Run(() =>
        {
            using var sftp = new SftpClient(cfg.Host, port, cfg.Username, cfg.Password);
            sftp.Connect();
            var remote = string.IsNullOrWhiteSpace(cfg.RemotePath) ? "working_proxies.txt" : cfg.RemotePath;
            using var ms = new MemoryStream(Encoding.UTF8.GetBytes(payload));
            sftp.UploadFile(ms, remote, canOverride: true);
            sftp.Disconnect();

            if (!string.IsNullOrWhiteSpace(cfg.ExtraParam))
            {
                using var ssh = new SshClient(cfg.Host, port, cfg.Username, cfg.Password);
                ssh.Connect();
                ssh.RunCommand(cfg.ExtraParam);
                ssh.Disconnect();
            }
        }, ct);
        return (true, $"SFTP uploaded {count} proxies to {cfg.Host}:{port}");
    }

    private static async Task<(bool, string)> PublishSmbAsync(SyncPublisherConfig cfg, string payload, int count, CancellationToken ct)
    {
        var targetPath = string.IsNullOrWhiteSpace(cfg.RemotePath) ? cfg.Host : cfg.RemotePath;
        if (!string.IsNullOrWhiteSpace(cfg.Username) && targetPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var parts = targetPath.TrimStart('\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                var shareRoot = $@"\\{parts[0]}\{parts[1]}";
                var psi = new ProcessStartInfo("net", $"use \"{shareRoot}\" \"{cfg.Password}\" /user:\"{cfg.Username}\"")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using var p = Process.Start(psi);
                if (p != null) await p.WaitForExitAsync(ct);
            }
        }
        var dir = Path.GetDirectoryName(targetPath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        await File.WriteAllTextAsync(targetPath, payload, Encoding.UTF8, ct);
        return (true, $"Network/SMB wrote {count} proxies to {targetPath}");
    }

    private static async Task<(bool, string)> PublishEmailAsync(SyncPublisherConfig cfg, string payload, int count, CancellationToken ct)
    {
        int port = cfg.Port > 0 ? cfg.Port : 587;
        var toAddr = string.IsNullOrWhiteSpace(cfg.ExtraParam) ? cfg.Username : cfg.ExtraParam.Trim();
        using var smtp = new SmtpClient(cfg.Host, port)
        {
            EnableSsl = cfg.UseSsl,
            Credentials = new NetworkCredential(cfg.Username, cfg.Password)
        };
        using var mail = new MailMessage(cfg.Username, toAddr)
        {
            Subject = $"CheckProxy Working List ({count} proxies) - {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC",
            Body = $"Attached are {count} verified working proxies (format: {cfg.ExportFormat}).\n\nTop 10:\n" +
                   string.Join("\n", payload.Split('\n').Take(10))
        };
        var ms = new MemoryStream(Encoding.UTF8.GetBytes(payload));
        mail.Attachments.Add(new Attachment(ms, $"working_proxies.{ (cfg.ExportFormat == "json" ? "json" : cfg.ExportFormat == "csv" ? "csv" : "txt") }"));
        await smtp.SendMailAsync(mail, ct);
        return (true, $"Email sent ({count} proxies) to {toAddr}");
    }

    private static async Task<(bool, string)> PublishWebPostAsync(SyncPublisherConfig cfg, string payload, int count, CancellationToken ct)
    {
        var url = cfg.Host.Trim();
        var mime = cfg.ExportFormat.Equals("json", StringComparison.OrdinalIgnoreCase) ? "application/json" : "text/plain";
        using var msg = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(payload, Encoding.UTF8, mime)
        };
        if (!string.IsNullOrWhiteSpace(cfg.Username) && !string.IsNullOrWhiteSpace(cfg.Password))
        {
            var creds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{cfg.Username}:{cfg.Password}"));
            msg.Headers.TryAddWithoutValidation("Authorization", $"Basic {creds}");
        }
        if (!string.IsNullOrWhiteSpace(cfg.ExtraParam))
        {
            foreach (var line in cfg.ExtraParam.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var idx = line.IndexOf(':');
                if (idx > 0) msg.Headers.TryAddWithoutValidation(line[..idx].Trim(), line[(idx + 1)..].Trim());
            }
        }
        var resp = await UploadHttp.SendAsync(msg, ct);
        return (resp.IsSuccessStatusCode, $"Web POST {url} -> HTTP {(int)resp.StatusCode} ({count} proxies)");
    }

    private static async Task<(bool, string)> PublishMySqlAsync(SyncPublisherConfig cfg, IReadOnlyList<ProxyEntry> working, CancellationToken ct)
    {
        int port = cfg.Port > 0 ? cfg.Port : 3306;
        var db = string.IsNullOrWhiteSpace(cfg.RemotePath) ? "checkproxy" : cfg.RemotePath.Trim();
        var table = string.IsNullOrWhiteSpace(cfg.ExtraParam) ? "working_proxies" : cfg.ExtraParam.Trim().Replace("`", "");
        var connStr = $"Server={cfg.Host};Port={port};Database={db};User ID={cfg.Username};Password={cfg.Password};SslMode={(cfg.UseSsl ? "Preferred" : "None")};";

        await using var conn = new MySqlConnection(connStr);
        await conn.OpenAsync(ct);

        var createSql = $@"
CREATE TABLE IF NOT EXISTS `{table}` (
  `proxy_id` VARCHAR(128) NOT NULL PRIMARY KEY,
  `host` VARCHAR(64) NOT NULL,
  `port` INT NOT NULL,
  `protocol` VARCHAR(16) NOT NULL,
  `ip_type` VARCHAR(24) NOT NULL,
  `country_code` VARCHAR(8) NOT NULL,
  `latency_ms` INT NOT NULL,
  `score` DOUBLE NOT NULL,
  `uptime_percent` DOUBLE NOT NULL,
  `is_working` TINYINT(1) NOT NULL DEFAULT 1,
  `updated_utc` DATETIME NOT NULL
);";
        await using (var cmd = new MySqlCommand(createSql, conn))
            await cmd.ExecuteNonQueryAsync(ct);

        await using (var markOld = new MySqlCommand($"UPDATE `{table}` SET `is_working` = 0;", conn))
            await markOld.ExecuteNonQueryAsync(ct);

        var upsertSql = $@"
INSERT INTO `{table}` (`proxy_id`,`host`,`port`,`protocol`,`ip_type`,`country_code`,`latency_ms`,`score`,`uptime_percent`,`is_working`,`updated_utc`)
VALUES (@id,@host,@port,@proto,@iptype,@cc,@lat,@score,@uptime,1,@upd)
ON DUPLICATE KEY UPDATE `latency_ms`=VALUES(`latency_ms`),`score`=VALUES(`score`),`uptime_percent`=VALUES(`uptime_percent`),`ip_type`=VALUES(`ip_type`),`country_code`=VALUES(`country_code`),`is_working`=1,`updated_utc`=VALUES(`updated_utc`);";

        var now = DateTime.UtcNow;
        foreach (var p in working)
        {
            await using var cmd = new MySqlCommand(upsertSql, conn);
            cmd.Parameters.AddWithValue("@id", p.Id);
            cmd.Parameters.AddWithValue("@host", p.Host);
            cmd.Parameters.AddWithValue("@port", p.Port);
            cmd.Parameters.AddWithValue("@proto", p.Protocol.ToString());
            cmd.Parameters.AddWithValue("@iptype", p.IpType.ToString());
            cmd.Parameters.AddWithValue("@cc", p.CountryCode ?? "");
            cmd.Parameters.AddWithValue("@lat", p.LatencyMs);
            cmd.Parameters.AddWithValue("@score", p.Score);
            cmd.Parameters.AddWithValue("@uptime", p.UptimePercent);
            cmd.Parameters.AddWithValue("@upd", now);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        return (true, $"MySQL synced {working.Count} working proxies to {db}.{table}");
    }
}
