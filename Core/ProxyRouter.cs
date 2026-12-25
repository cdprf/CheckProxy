using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CheckProxy.Core;

public class ProxyRouter
{
    private readonly ProxyPool _pool;
    private TcpListener? _httpListener;
    private TcpListener? _socksListener;
    private readonly List<TcpListener> _virtualListeners = new();
    private CancellationTokenSource? _cts;

    private long _totalRequests;
    private long _successRequests;
    private long _failedRequests;
    private long _blockedRequests;
    private long _activeConnections;
    private long _bytesTransferred;
    private long _latencySumMs;
    private long _latencyCount;
    private readonly ConcurrentDictionary<string, long> _domainHits = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<RouterRequestLog> _recentLogs = new();

    public bool IsRunning { get; private set; }
    public event Action<RouterRequestLog>? RequestLogged;

    public ProxyRouter(ProxyPool pool)
    {
        _pool = pool;
    }

    public object GetStats()
    {
        long total = Interlocked.Read(ref _totalRequests);
        long ok = Interlocked.Read(ref _successRequests);
        long latCnt = Interlocked.Read(ref _latencyCount);
        return new
        {
            IsRunning,
            HttpPort = _pool.Router.HttpPort,
            SocksPort = _pool.Router.SocksPort,
            Strategy = _pool.Router.Strategy.ToString(),
            TotalRequests = total,
            SuccessRequests = ok,
            FailedRequests = Interlocked.Read(ref _failedRequests),
            BlockedRequests = Interlocked.Read(ref _blockedRequests),
            SuccessRatePercent = total > 0 ? Math.Round(ok * 100.0 / total, 1) : 100.0,
            AvgLatencyMs = latCnt > 0 ? (int)(Interlocked.Read(ref _latencySumMs) / latCnt) : 0,
            ActiveConnections = Interlocked.Read(ref _activeConnections),
            BytesTransferred = Interlocked.Read(ref _bytesTransferred),
            TopDomains = _domainHits.OrderByDescending(kv => kv.Value).Take(8).Select(kv => new { Domain = kv.Key, Hits = kv.Value }).ToList(),
            RecentLogs = _recentLogs.Reverse().Take(80).ToList()
        };
    }

    public void Start()
    {
        if (IsRunning) return;
        _cts = new CancellationTokenSource();
        var bindIp = _pool.Router.AllowLan ? IPAddress.Any : IPAddress.Loopback;

        if (_pool.Router.HttpPort > 0)
        {
            _httpListener = new TcpListener(bindIp, _pool.Router.HttpPort);
            _httpListener.Start();
            _ = AcceptLoopAsync(_httpListener, isSocks: false, _cts.Token);
        }

        if (_pool.Router.SocksPort > 0)
        {
            _socksListener = new TcpListener(bindIp, _pool.Router.SocksPort);
            _socksListener.Start();
            _ = AcceptLoopAsync(_socksListener, isSocks: true, _cts.Token);
        }

        foreach (var gw in _pool.Router.VirtualGateways.Where(g => g.Enabled && g.Port > 0 && g.Port != _pool.Router.HttpPort && g.Port != _pool.Router.SocksPort))
        {
            try
            {
                var vl = new TcpListener(bindIp, gw.Port);
                vl.Start();
                _virtualListeners.Add(vl);
                _ = AcceptLoopAsync(vl, isSocks: false, _cts.Token, gw);
            }
            catch { }
        }

        IsRunning = true;
    }

    public void Stop()
    {
        if (!IsRunning) return;
        IsRunning = false;
        try { _cts?.Cancel(); } catch { }
        try { _httpListener?.Stop(); } catch { }
        try { _socksListener?.Stop(); } catch { }
        foreach (var vl in _virtualListeners) { try { vl.Stop(); } catch { } }
        _virtualListeners.Clear();
        _httpListener = null;
        _socksListener = null;
    }

    private async Task AcceptLoopAsync(TcpListener listener, bool isSocks, CancellationToken ct, VirtualGatewayConfig? gateway = null)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync(ct);
                _ = Task.Run(() => isSocks ? HandleSocksClientAsync(client, ct) : HandleHttpClientAsync(client, ct, gateway), ct);
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private async Task HandleHttpClientAsync(TcpClient client, CancellationToken ct, VirtualGatewayConfig? gateway = null)
    {
        Interlocked.Increment(ref _activeConnections);
        Interlocked.Increment(ref _totalRequests);
        var sw = Stopwatch.StartNew();
        string targetDisplay = "";
        string upstreamDisplay = "NONE";
        long bytes = 0;

        try
        {
            using (client)
            {
                client.ReceiveTimeout = 30000;
                client.SendTimeout = 30000;
                var clientStream = client.GetStream();

                if (_pool.Router.MaxConcurrentConnections > 0 &&
                    Interlocked.Read(ref _activeConnections) > _pool.Router.MaxConcurrentConnections)
                {
                    await clientStream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 21\r\n\r\nMax connections limit"), ct);
                    Interlocked.Increment(ref _failedRequests);
                    return;
                }

                var headerBytes = await ReadHttpHeaderBytesAsync(clientStream, ct);
                if (headerBytes.Length == 0) return;

                var headerText = Encoding.ASCII.GetString(headerBytes);
                var lines = headerText.Split("\r\n", StringSplitOptions.None);
                var firstLineParts = lines[0].Split(' ', 3);
                if (firstLineParts.Length < 2) return;

                var method = firstLineParts[0].ToUpperInvariant();
                var rawTarget = firstLineParts[1];
                bool isConnect = method == "CONNECT";

                string targetHost;
                int targetPort;
                string pathAndQuery = "/";
                if (isConnect)
                {
                    var hp = rawTarget.Split(':');
                    targetHost = hp[0];
                    targetPort = hp.Length > 1 && int.TryParse(hp[1], out int p) ? p : 443;
                }
                else
                {
                    var uri = new Uri(rawTarget.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                        ? rawTarget
                        : $"http://{ExtractHostHeader(lines)}{rawTarget}");
                    targetHost = uri.Host;
                    targetPort = uri.Port;
                    pathAndQuery = uri.PathAndQuery;
                }

                targetDisplay = $"{targetHost}:{targetPort}";
                var reqHeaders = ParseHeadersDict(lines);
                var (authUser, authPass) = ExtractProxyAuthCredentials(reqHeaders);
                if (!ValidateRouterAuth(authUser, authPass))
                {
                    await clientStream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"CheckProxy\"\r\nContent-Length: 0\r\n\r\n"), ct);
                    Interlocked.Increment(ref _failedRequests);
                    LogRequest("HTTP", targetDisplay, "AUTH_FAIL", false, (int)sw.ElapsedMilliseconds, 0, "407 Auth Required");
                    return;
                }

                if (IsDomainBlocked(targetHost))
                {
                    await clientStream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 403 Forbidden\r\nContent-Length: 14\r\n\r\nDomain blocked"), ct);
                    Interlocked.Increment(ref _blockedRequests);
                    LogRequest("HTTP", targetDisplay, "BLOCKED", false, (int)sw.ElapsedMilliseconds, 0, "Blocked domain");
                    return;
                }

                _domainHits.AddOrUpdate(targetHost, 1, (_, c) => c + 1);
                var (reqCountry, reqSession, reqProto, reqTag, reqIpType) = ParseCommercialAuthUser(authUser);
                if (gateway != null)
                {
                    if (string.IsNullOrWhiteSpace(reqCountry) && !string.IsNullOrWhiteSpace(gateway.CountryCode))
                        reqCountry = gateway.CountryCode;
                    if (string.IsNullOrWhiteSpace(reqTag) && !string.IsNullOrWhiteSpace(gateway.RequiredTag))
                        reqTag = gateway.RequiredTag;
                    if (!reqIpType.HasValue && gateway.RequiredIpType.HasValue)
                        reqIpType = gateway.RequiredIpType;
                }

                // Check Router-level Service Emulation for plain HTTP requests
                if (!isConnect && _pool.Emulation.InterceptInRouter)
                {
                    var clientIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "127.0.0.1";
                    var emulated = ServiceEmulator.TryMatch(_pool.Emulation, targetHost, pathAndQuery, clientIp, reqHeaders, _pool, GetStats());
                    if (emulated != null)
                    {
                        var rawResp = ServiceEmulator.BuildRawHttpResponse(emulated);
                        await clientStream.WriteAsync(rawResp, ct);
                        Interlocked.Increment(ref _successRequests);
                        Interlocked.Add(ref _bytesTransferred, rawResp.Length);
                        LogRequest("HTTP", targetDisplay + pathAndQuery, "EMULATED", true, (int)sw.ElapsedMilliseconds, rawResp.Length, "");
                        return;
                    }
                }
                var tried = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                int maxAttempts = Math.Max(1, _pool.Router.MaxRetries);

                for (int attempt = 0; attempt < maxAttempts; attempt++)
                {
                    var (useDirect, selected) = _pool.SelectProxyForTarget(targetHost, tried, reqProto, reqCountry, reqSession, reqTag, reqIpType);
                    if (!useDirect && selected == null)
                        break;

                    if (useDirect)
                    {
                        upstreamDisplay = "DIRECT";
                        using var directTcp = new TcpClient();
                        await directTcp.ConnectAsync(targetHost, targetPort, ct);
                        var directStream = directTcp.GetStream();

                        if (isConnect)
                        {
                            await clientStream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"), ct);
                        }
                        else
                        {
                            await directStream.WriteAsync(headerBytes, ct);
                        }

                        bytes = await RelayBiDirectionalAsync(clientStream, directStream, ct);
                        Interlocked.Increment(ref _successRequests);
                        LogRequest("HTTP", targetDisplay, upstreamDisplay, true, (int)sw.ElapsedMilliseconds, bytes, "");
                        return;
                    }

                    tried.Add(selected!.Id);
                    upstreamDisplay = selected.Id;

                    try
                    {
                        using var upstreamTcp = await ConnectThroughUpstreamAsync(selected, targetHost, targetPort, isConnect, headerBytes, ct);
                        var upStream = upstreamTcp.GetStream();

                        if (isConnect)
                            await clientStream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"), ct);

                        bytes = await RelayBiDirectionalAsync(clientStream, upStream, ct);
                        _pool.RecordRouterOutcome(selected.Id, true, (int)sw.ElapsedMilliseconds, null, bytes);
                        Interlocked.Increment(ref _successRequests);
                        LogRequest("HTTP", targetDisplay, upstreamDisplay, true, (int)sw.ElapsedMilliseconds, bytes, "");
                        return;
                    }
                    catch (Exception ex)
                    {
                        _pool.RecordRouterOutcome(selected.Id, false, (int)sw.ElapsedMilliseconds, ex.Message);
                    }
                }

                if (_pool.Router.FallbackToDirectOnEmpty)
                {
                    upstreamDisplay = "DIRECT_FALLBACK";
                    using var directTcp = new TcpClient();
                    await directTcp.ConnectAsync(targetHost, targetPort, ct);
                    var directStream = directTcp.GetStream();
                    if (isConnect)
                        await clientStream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"), ct);
                    else
                        await directStream.WriteAsync(headerBytes, ct);
                    bytes = await RelayBiDirectionalAsync(clientStream, directStream, ct);
                    Interlocked.Increment(ref _successRequests);
                    LogRequest("HTTP", targetDisplay, upstreamDisplay, true, (int)sw.ElapsedMilliseconds, bytes, "");
                    return;
                }

                string failReason = tried.Count == 0
                    ? (_pool.ExplainNoRouterProxy(targetHost) ?? "No matching upstream proxy available in router pool")
                    : "All upstream attempts failed";
                var errBody = isConnect ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(failReason);
                var respHead = Encoding.ASCII.GetBytes($"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {errBody.Length}\r\nConnection: close\r\n\r\n");
                await clientStream.WriteAsync(respHead, ct);
                if (errBody.Length > 0)
                    await clientStream.WriteAsync(errBody, ct);
                Interlocked.Increment(ref _failedRequests);
                LogRequest("HTTP", targetDisplay, upstreamDisplay, false, (int)sw.ElapsedMilliseconds, 0, failReason);
            }
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _failedRequests);
            if (!string.IsNullOrEmpty(targetDisplay))
                LogRequest("HTTP", targetDisplay, upstreamDisplay, false, (int)sw.ElapsedMilliseconds, bytes, ex.Message);
        }
        finally
        {
            Interlocked.Decrement(ref _activeConnections);
        }
    }

    private async Task HandleSocksClientAsync(TcpClient client, CancellationToken ct)
    {
        Interlocked.Increment(ref _activeConnections);
        Interlocked.Increment(ref _totalRequests);
        var sw = Stopwatch.StartNew();
        string targetDisplay = "";
        string upstreamDisplay = "NONE";
        long bytes = 0;

        try
        {
            using (client)
            {
                var stream = client.GetStream();
                var greet = new byte[2];
                if (await stream.ReadAsync(greet, ct) < 2 || greet[0] != 0x05)
                    return;

                int nMethods = greet[1];
                var methods = new byte[nMethods];
                if (nMethods > 0) await ReadExactAsync(stream, methods, ct);

                // Reply: Require Username/Password (0x02) if RequireAuth, else No auth (0x00)
                if (_pool.Router.MaxConcurrentConnections > 0 &&
                    Interlocked.Read(ref _activeConnections) > _pool.Router.MaxConcurrentConnections)
                {
                    await stream.WriteAsync(new byte[] { 0x05, 0xFF }, ct);
                    Interlocked.Increment(ref _failedRequests);
                    return;
                }

                if (_pool.Router.RequireAuth)
                {
                    await stream.WriteAsync(new byte[] { 0x05, 0x02 }, ct);
                    var subVer = new byte[2];
                    if (!await ReadExactAsync(stream, subVer, ct) || subVer[1] == 0) return;
                    var uBytes = new byte[subVer[1]];
                    if (!await ReadExactAsync(stream, uBytes, ct)) return;
                    var pLen = new byte[1];
                    if (!await ReadExactAsync(stream, pLen, ct)) return;
                    var pBytes = new byte[pLen[0]];
                    if (pLen[0] > 0 && !await ReadExactAsync(stream, pBytes, ct)) return;

                    var sUser = Encoding.UTF8.GetString(uBytes);
                    var sPass = Encoding.UTF8.GetString(pBytes);
                    if (!ValidateRouterAuth(sUser, sPass))
                    {
                        await stream.WriteAsync(new byte[] { 0x01, 0x01 }, ct);
                        Interlocked.Increment(ref _failedRequests);
                        return;
                    }
                    await stream.WriteAsync(new byte[] { 0x01, 0x00 }, ct);
                }
                else
                {
                    await stream.WriteAsync(new byte[] { 0x05, 0x00 }, ct);
                }

                // Read SOCKS5 request header: VER(1) CMD(1) RSV(1) ATYP(1)
                var reqHead = new byte[4];
                if (!await ReadExactAsync(stream, reqHead, ct) || reqHead[1] != 0x01)
                {
                    await stream.WriteAsync(new byte[] { 0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct);
                    return;
                }

                string targetHost;
                if (reqHead[3] == 0x01) // IPv4
                {
                    var ip = new byte[4];
                    await ReadExactAsync(stream, ip, ct);
                    targetHost = new IPAddress(ip).ToString();
                }
                else if (reqHead[3] == 0x03) // Domain
                {
                    var lenBuf = new byte[1];
                    await ReadExactAsync(stream, lenBuf, ct);
                    var domBuf = new byte[lenBuf[0]];
                    await ReadExactAsync(stream, domBuf, ct);
                    targetHost = Encoding.ASCII.GetString(domBuf);
                }
                else if (reqHead[3] == 0x04) // IPv6
                {
                    var ip = new byte[16];
                    await ReadExactAsync(stream, ip, ct);
                    targetHost = new IPAddress(ip).ToString();
                }
                else return;

                var portBuf = new byte[2];
                await ReadExactAsync(stream, portBuf, ct);
                int targetPort = (portBuf[0] << 8) | portBuf[1];
                targetDisplay = $"{targetHost}:{targetPort}";

                if (IsDomainBlocked(targetHost))
                {
                    await stream.WriteAsync(new byte[] { 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct);
                    Interlocked.Increment(ref _blockedRequests);
                    LogRequest("SOCKS5", targetDisplay, "BLOCKED", false, (int)sw.ElapsedMilliseconds, 0, "Blocked domain");
                    return;
                }

                _domainHits.AddOrUpdate(targetHost, 1, (_, c) => c + 1);

                var tried = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                int maxAttempts = Math.Max(1, _pool.Router.MaxRetries);

                for (int attempt = 0; attempt < maxAttempts; attempt++)
                {
                    var (useDirect, selected) = _pool.SelectProxyForTarget(targetHost, tried);
                    if (!useDirect && selected == null) break;

                    if (useDirect)
                    {
                        upstreamDisplay = "DIRECT";
                        using var directTcp = new TcpClient();
                        await directTcp.ConnectAsync(targetHost, targetPort, ct);
                        await stream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct);
                        bytes = await RelayBiDirectionalAsync(stream, directTcp.GetStream(), ct);
                        Interlocked.Increment(ref _successRequests);
                        LogRequest("SOCKS5", targetDisplay, upstreamDisplay, true, (int)sw.ElapsedMilliseconds, bytes, "");
                        return;
                    }

                    tried.Add(selected!.Id);
                    upstreamDisplay = selected.Id;

                    try
                    {
                        using var upstreamTcp = await ConnectThroughUpstreamAsync(selected, targetHost, targetPort, isConnectTunnel: true, null, ct);
                        await stream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct);
                        bytes = await RelayBiDirectionalAsync(stream, upstreamTcp.GetStream(), ct);
                        _pool.RecordRouterOutcome(selected.Id, true, (int)sw.ElapsedMilliseconds, null, bytes);
                        Interlocked.Increment(ref _successRequests);
                        LogRequest("SOCKS5", targetDisplay, upstreamDisplay, true, (int)sw.ElapsedMilliseconds, bytes, "");
                        return;
                    }
                    catch (Exception ex)
                    {
                        _pool.RecordRouterOutcome(selected.Id, false, (int)sw.ElapsedMilliseconds, ex.Message);
                    }
                }

                string failReason = tried.Count == 0
                    ? (_pool.ExplainNoRouterProxy(targetHost) ?? "No matching upstream proxy available in router pool")
                    : "All upstream attempts failed";
                await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct);
                Interlocked.Increment(ref _failedRequests);
                LogRequest("SOCKS5", targetDisplay, upstreamDisplay, false, (int)sw.ElapsedMilliseconds, 0, failReason);
            }
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _failedRequests);
            if (!string.IsNullOrEmpty(targetDisplay))
                LogRequest("SOCKS5", targetDisplay, upstreamDisplay, false, (int)sw.ElapsedMilliseconds, bytes, ex.Message);
        }
        finally
        {
            Interlocked.Decrement(ref _activeConnections);
        }
    }

    private async Task<TcpClient> ConnectThroughUpstreamAsync(
        ProxyEntry upstream,
        string targetHost,
        int targetPort,
        bool isConnectTunnel,
        byte[]? rawHttpRequest,
        CancellationToken ct)
    {
        var tcp = new TcpClient();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(8000);

        try
        {
            ProxyEntry? hop1 = (_pool.Router.EnableChaining && !string.IsNullOrWhiteSpace(_pool.Router.ChainProxyUri))
                ? ProxyFinder.ParseContent(_pool.Router.ChainProxyUri, ProxyProtocol.Socks5, "chain").FirstOrDefault()
                : null;
            if (hop1 != null && !hop1.Id.Equals(upstream.Id, StringComparison.OrdinalIgnoreCase))
            {
                await tcp.ConnectAsync(hop1.Host, hop1.Port, timeoutCts.Token);
                var hop1Stream = tcp.GetStream();
                await HandshakeToNextHopAsync(hop1Stream, hop1, upstream.Host, upstream.Port, timeoutCts.Token);
            }
            else
            {
                await tcp.ConnectAsync(upstream.Host, upstream.Port, timeoutCts.Token);
            }
            var stream = tcp.GetStream();

            if (upstream.Protocol == ProxyProtocol.Socks5)
            {
                await Socks5HandshakeAndConnectAsync(stream, upstream, targetHost, targetPort, timeoutCts.Token);
                if (!isConnectTunnel && rawHttpRequest != null)
                    await stream.WriteAsync(rawHttpRequest, timeoutCts.Token);
                return tcp;
            }

            if (upstream.Protocol == ProxyProtocol.Socks4)
            {
                await Socks4ConnectAsync(stream, targetHost, targetPort, timeoutCts.Token);
                if (!isConnectTunnel && rawHttpRequest != null)
                    await stream.WriteAsync(rawHttpRequest, timeoutCts.Token);
                return tcp;
            }

            // Upstream is HTTP / HTTPS proxy
            if (isConnectTunnel)
            {
                var sb = new StringBuilder();
                sb.Append($"CONNECT {targetHost}:{targetPort} HTTP/1.1\r\nHost: {targetHost}:{targetPort}\r\n");
                if (!string.IsNullOrWhiteSpace(upstream.Username))
                {
                    var creds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{upstream.Username}:{upstream.Password ?? ""}"));
                    sb.Append($"Proxy-Authorization: Basic {creds}\r\n");
                }
                sb.Append("Proxy-Connection: keep-alive\r\n\r\n");
                await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), timeoutCts.Token);

                var respBytes = await ReadHttpHeaderBytesAsync(stream, timeoutCts.Token);
                var respText = Encoding.ASCII.GetString(respBytes);
                if (!respText.Contains("200", StringComparison.Ordinal))
                    throw new IOException("Upstream rejected CONNECT: " + respText.Split('\r')[0]);
            }
            else if (rawHttpRequest != null)
            {
                await stream.WriteAsync(rawHttpRequest, timeoutCts.Token);
            }

            return tcp;
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    private static async Task Socks5HandshakeAndConnectAsync(
        NetworkStream stream, ProxyEntry upstream, string host, int port, CancellationToken ct)
    {
        bool hasAuth = !string.IsNullOrWhiteSpace(upstream.Username);
        await stream.WriteAsync(hasAuth ? new byte[] { 0x05, 0x02, 0x00, 0x02 } : new byte[] { 0x05, 0x01, 0x00 }, ct);
        var sel = new byte[2];
        if (!await ReadExactAsync(stream, sel, ct) || sel[0] != 0x05)
            throw new IOException("Invalid SOCKS5 greeting");

        if (sel[1] == 0x02 && hasAuth)
        {
            var u = Encoding.UTF8.GetBytes(upstream.Username!);
            var p = Encoding.UTF8.GetBytes(upstream.Password ?? "");
            var authReq = new byte[3 + u.Length + p.Length];
            authReq[0] = 0x01;
            authReq[1] = (byte)u.Length;
            Buffer.BlockCopy(u, 0, authReq, 2, u.Length);
            authReq[2 + u.Length] = (byte)p.Length;
            Buffer.BlockCopy(p, 0, authReq, 3 + u.Length, p.Length);
            await stream.WriteAsync(authReq, ct);

            var authResp = new byte[2];
            if (!await ReadExactAsync(stream, authResp, ct) || authResp[1] != 0x00)
                throw new IOException("SOCKS5 auth failed");
        }
        else if (sel[1] != 0x00)
        {
            throw new IOException("Unsupported SOCKS5 auth method");
        }

        var hostBytes = Encoding.ASCII.GetBytes(host);
        var req = new byte[7 + hostBytes.Length];
        req[0] = 0x05;
        req[1] = 0x01; // CONNECT
        req[2] = 0x00;
        req[3] = 0x03; // DOMAIN
        req[4] = (byte)hostBytes.Length;
        Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
        req[5 + hostBytes.Length] = (byte)(port >> 8);
        req[6 + hostBytes.Length] = (byte)(port & 0xFF);

        await stream.WriteAsync(req, ct);
        var resp = new byte[4];
        if (!await ReadExactAsync(stream, resp, ct) || resp[1] != 0x00)
            throw new IOException($"SOCKS5 connect failed code {resp[1]}");

        int skip = resp[3] switch { 0x01 => 6, 0x04 => 18, 0x03 => -1, _ => 0 };
        if (skip == -1)
        {
            var l = new byte[1];
            await ReadExactAsync(stream, l, ct);
            skip = l[0] + 2;
        }
        if (skip > 0) await ReadExactAsync(stream, new byte[skip], ct);
    }

    private static async Task Socks4ConnectAsync(NetworkStream stream, string host, int port, CancellationToken ct)
    {
        var ip = IPAddress.TryParse(host, out var parsed)
            ? parsed
            : (await Dns.GetHostAddressesAsync(host, ct)).First(a => a.AddressFamily == AddressFamily.InterNetwork);
        var ipBytes = ip.GetAddressBytes();
        var req = new byte[] { 0x04, 0x01, (byte)(port >> 8), (byte)(port & 0xFF), ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3], 0x00 };
        await stream.WriteAsync(req, ct);
        var resp = new byte[8];
        if (!await ReadExactAsync(stream, resp, ct) || resp[1] != 0x5A)
            throw new IOException($"SOCKS4 connect failed code {resp[1]}");
    }

    private async Task<long> RelayBiDirectionalAsync(Stream a, Stream b, CancellationToken ct)
    {
        long total = 0;
        var t1 = Task.Run(async () =>
        {
            var buf = new byte[16384];
            try
            {
                int r;
                while ((r = await a.ReadAsync(buf, ct)) > 0)
                {
                    await b.WriteAsync(buf.AsMemory(0, r), ct);
                    Interlocked.Add(ref total, r);
                    Interlocked.Add(ref _bytesTransferred, r);
                }
            }
            catch { }
        }, ct);

        var t2 = Task.Run(async () =>
        {
            var buf = new byte[16384];
            try
            {
                int r;
                while ((r = await b.ReadAsync(buf, ct)) > 0)
                {
                    await a.WriteAsync(buf.AsMemory(0, r), ct);
                    Interlocked.Add(ref total, r);
                    Interlocked.Add(ref _bytesTransferred, r);
                }
            }
            catch { }
        }, ct);

        await Task.WhenAny(t1, t2);
        return total;
    }

    private static async Task<byte[]> ReadHttpHeaderBytesAsync(Stream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buf = new byte[1];
        int match = 0;
        while (ms.Length < 32768)
        {
            int r = await stream.ReadAsync(buf, ct);
            if (r == 0) break;
            ms.WriteByte(buf[0]);
            if ((match == 0 || match == 2) && buf[0] == '\r') match++;
            else if ((match == 1 || match == 3) && buf[0] == '\n') match++;
            else match = buf[0] == '\r' ? 1 : 0;
            if (match == 4) break;
        }
        return ms.ToArray();
    }

    private static string ExtractHostHeader(string[] lines)
    {
        foreach (var l in lines)
        {
            if (l.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
                return l[5..].Trim();
        }
        return "";
    }

    private bool ValidateRouterAuth(string? username, string? password)
    {
        if (!_pool.Router.RequireAuth) return true;
        if (string.IsNullOrEmpty(password) && !string.IsNullOrEmpty(_pool.Router.AuthPassword)) return false;
        if (!string.Equals(password ?? "", _pool.Router.AuthPassword ?? "", StringComparison.Ordinal)) return false;
        if (string.IsNullOrWhiteSpace(_pool.Router.AuthUsername)) return true;
        var u = username ?? "";
        return u.Equals(_pool.Router.AuthUsername, StringComparison.OrdinalIgnoreCase) ||
               u.StartsWith(_pool.Router.AuthUsername + "-", StringComparison.OrdinalIgnoreCase) ||
               u.StartsWith(_pool.Router.AuthUsername + "_", StringComparison.OrdinalIgnoreCase);
    }

    private bool IsDomainBlocked(string host)
    {
        if (_pool.Router.BlockedDomains.Count == 0 || string.IsNullOrWhiteSpace(host)) return false;
        foreach (var pat in _pool.Router.BlockedDomains)
        {
            if (string.IsNullOrWhiteSpace(pat)) continue;
            var regex = "^" + System.Text.RegularExpressions.Regex.Escape(pat.Trim()).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            if (System.Text.RegularExpressions.Regex.IsMatch(host, regex, System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                return true;
        }
        return false;
    }

    private static async Task HandshakeToNextHopAsync(NetworkStream stream, ProxyEntry hop1, string nextHost, int nextPort, CancellationToken ct)
    {
        if (hop1.Protocol == ProxyProtocol.Socks5)
        {
            await Socks5HandshakeAndConnectAsync(stream, hop1, nextHost, nextPort, ct);
            return;
        }
        if (hop1.Protocol == ProxyProtocol.Socks4)
        {
            await Socks4ConnectAsync(stream, nextHost, nextPort, ct);
            return;
        }
        var sb = new StringBuilder();
        sb.Append($"CONNECT {nextHost}:{nextPort} HTTP/1.1\r\nHost: {nextHost}:{nextPort}\r\n");
        if (!string.IsNullOrWhiteSpace(hop1.Username))
        {
            var creds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{hop1.Username}:{hop1.Password ?? ""}"));
            sb.Append($"Proxy-Authorization: Basic {creds}\r\n");
        }
        sb.Append("Proxy-Connection: keep-alive\r\n\r\n");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), ct);
        var respBytes = await ReadHttpHeaderBytesAsync(stream, ct);
        var respText = Encoding.ASCII.GetString(respBytes);
        if (!respText.Contains("200", StringComparison.Ordinal))
            throw new IOException("Chain hop1 rejected CONNECT: " + respText.Split('\r')[0]);
    }

    private static (string? Username, string? Password) ExtractProxyAuthCredentials(Dictionary<string, string> headers)
    {
        if (!headers.TryGetValue("Proxy-Authorization", out var auth)) return (null, null);
        var parts = auth.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 2 && parts[0].Equals("Basic", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(parts[1]));
                var colon = decoded.IndexOf(':');
                return colon >= 0 ? (decoded[..colon], decoded[(colon + 1)..]) : (decoded, "");
            }
            catch { }
        }
        return (null, null);
    }

    private static (string? CountryCode, string? SessionId, ProxyProtocol? Protocol, string? Tag, ProxyIpType? IpType) ParseCommercialAuthUser(string? username)
    {
        if (string.IsNullOrWhiteSpace(username))
            return (null, null, null, null, null);

        string? country = null;
        string? session = null;
        ProxyProtocol? proto = null;
        string? tag = null;
        ProxyIpType? ipType = null;

        var mCountry = System.Text.RegularExpressions.Regex.Match(username, @"(?:^|[-_])country-([a-zA-Z]{2})(?:$|[-_])", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (mCountry.Success) country = mCountry.Groups[1].Value.ToUpperInvariant();

        var mSess = System.Text.RegularExpressions.Regex.Match(username, @"(?:^|[-_])session-([a-zA-Z0-9]+)(?:$|[-_])", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (mSess.Success) session = mSess.Groups[1].Value;

        var mProto = System.Text.RegularExpressions.Regex.Match(username, @"(?:^|[-_])proto-(http|https|socks4|socks5)(?:$|[-_])", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (mProto.Success && Enum.TryParse<ProxyProtocol>(mProto.Groups[1].Value, true, out var pr))
            proto = pr;

        var mTag = System.Text.RegularExpressions.Regex.Match(username, @"(?:^|[-_])tag-([a-zA-Z0-9]+)(?:$|[-_])", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (mTag.Success) tag = mTag.Groups[1].Value.ToLowerInvariant();

        var mType = System.Text.RegularExpressions.Regex.Match(username, @"(?:^|[-_])iptype-(mobile|residential|datacenter)(?:$|[-_])", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (mType.Success && Enum.TryParse<ProxyIpType>(mType.Groups[1].Value, true, out var it))
            ipType = it;

        return (country, session, proto, tag, ipType);
    }

    private static Dictionary<string, string> ParseHeadersDict(string[] lines)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < lines.Length; i++)
        {
            var idx = lines[i].IndexOf(':');
            if (idx > 0)
            {
                var k = lines[i][..idx].Trim();
                var v = lines[i][(idx + 1)..].Trim();
                dict[k] = v;
            }
        }
        return dict;
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int r = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct);
            if (r == 0) return false;
            offset += r;
        }
        return true;
    }

    private void LogRequest(string proto, string target, string upstream, bool ok, int ms, long bytes, string err)
    {
        if (ok && ms > 0)
        {
            Interlocked.Add(ref _latencySumMs, ms);
            Interlocked.Increment(ref _latencyCount);
        }
        var entry = new RouterRequestLog
        {
            TimestampUtc = DateTime.UtcNow,
            ClientProtocol = proto,
            TargetHost = target,
            UpstreamProxy = upstream,
            Success = ok,
            LatencyMs = ms,
            BytesTransferred = bytes,
            Error = err.Length > 90 ? err[..90] : err
        };
        _recentLogs.Enqueue(entry);
        while (_recentLogs.Count > 200) _recentLogs.TryDequeue(out _);
        RequestLogged?.Invoke(entry);
    }
}
