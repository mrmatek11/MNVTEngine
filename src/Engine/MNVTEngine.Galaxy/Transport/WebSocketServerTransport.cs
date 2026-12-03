// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;

namespace MNVTEngine.Galaxy.Transport;

/// <summary>
/// The server's end of Galaxy over WebSocket: a plain (ws) listener on a TCP port, each connection one peer whose binary
/// messages are its datagrams, reported from the connection's own address. For wss, put a TLS proxy in front of it.
/// The server above handles these peers exactly as UDP ones (handshake, cookies, encryption, limits).
/// </summary>
public sealed class WebSocketServerTransport : ITransport
{
    private const int MaxPeers = 4096;
    private const int MaxRequestBytes = 8192;
    private const int MaxQueued = 4096;
    private const int PeerQueue = 256;
    private static readonly TimeSpan UpgradeTimeout = TimeSpan.FromSeconds(10);

    private readonly ConcurrentQueue<(byte[] Buffer, int Length, IPEndPoint Remote)> _received = new();
    private readonly ConcurrentDictionary<IPEndPoint, Channel<byte[]>> _peers = new();
    private readonly AutoResetEvent _arrived = new(false);
    private readonly CancellationTokenSource _stop = new();
    private TcpListener? _listener;

    /// <summary>Listens on <paramref name="local"/> (TCP; the UDP port of the same number is a different port).</summary>
    public IPEndPoint Bind(IPEndPoint local)
    {
        ArgumentNullException.ThrowIfNull(local);
        var listener = local.Address.Equals(IPAddress.Any) || local.Address.Equals(IPAddress.IPv6Any)
            ? TcpListener.Create(local.Port)
            : new TcpListener(local);
        listener.Start();
        _listener = listener;
        _ = AcceptLoopAsync(listener);
        return (IPEndPoint)listener.LocalEndpoint;
    }

    /// <summary>True for an endpoint this transport has a connection for.</summary>
    public bool Owns(IPEndPoint remote) => _peers.ContainsKey(remote);

    public bool TryReceive(Span<byte> buffer, out int length, out IPEndPoint remote)
    {
        (length, remote) = (0, new IPEndPoint(IPAddress.IPv6Any, 0));
        while (_received.TryDequeue(out var datagram))
        {
            try
            {
                if (datagram.Length <= buffer.Length)
                {
                    datagram.Buffer.AsSpan(0, datagram.Length).CopyTo(buffer);
                    (length, remote) = (datagram.Length, datagram.Remote);
                    return true;
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(datagram.Buffer);
            }
        }

        return false;
    }

    public bool WaitForData(int timeoutMilliseconds) => !_received.IsEmpty || _arrived.WaitOne(Math.Max(0, timeoutMilliseconds));

    public void Send(ReadOnlySpan<byte> data, IPEndPoint remote)
    {
        ArgumentNullException.ThrowIfNull(remote);
        if (_peers.TryGetValue(remote, out var outgoing))
        {
            outgoing.Writer.TryWrite(data.ToArray());
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener)
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(_stop.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
            {
                if (_stop.IsCancellationRequested)
                {
                    return;
                }

                continue;
            }

            _ = ServeAsync(client);
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using (client)
        {
            var remote = (IPEndPoint)client.Client.RemoteEndPoint!;
            remote = remote.AddressFamily == AddressFamily.InterNetwork ? new IPEndPoint(remote.Address.MapToIPv6(), remote.Port) : remote;
            client.NoDelay = true;
            var stream = client.GetStream();
            try
            {
                using var upgrade = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                upgrade.CancelAfter(UpgradeTimeout);
                if (_peers.Count >= MaxPeers || !await UpgradeAsync(stream, upgrade.Token).ConfigureAwait(false))
                {
                    return;
                }

                using var socket = WebSocket.CreateFromStream(stream, new WebSocketCreationOptions { IsServer = true, KeepAliveInterval = TimeSpan.FromSeconds(20) });
                var outgoing = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(PeerQueue) { SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite });
                if (!_peers.TryAdd(remote, outgoing))
                {
                    return;
                }

                try
                {
                    var sending = SendLoopAsync(socket, outgoing.Reader);
                    await ReceiveLoopAsync(socket, remote).ConfigureAwait(false);
                    outgoing.Writer.TryComplete();
                    await sending.ConfigureAwait(false);
                }
                finally
                {
                    _peers.TryRemove(remote, out _);
                    outgoing.Writer.TryComplete();
                }
            }
            catch (Exception ex) when (ex is IOException or SocketException or WebSocketException or OperationCanceledException or ObjectDisposedException or ChannelClosedException)
            {
            }
        }
    }

    /// <summary>Reads the HTTP upgrade request and answers it (RFC 6455); anything else gets a 400.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5350", Justification = "RFC 6455 fixes SHA-1 for the handshake's accept key; it protects nothing.")]
    private static async Task<bool> UpgradeAsync(NetworkStream stream, CancellationToken cancellation)
    {
        var request = new byte[MaxRequestBytes];
        var length = 0;
        int end;
        while ((end = request.AsSpan(0, length).IndexOf("\r\n\r\n"u8)) < 0)
        {
            if (length == request.Length)
            {
                return false;
            }

            var read = await stream.ReadAsync(request.AsMemory(length), cancellation).ConfigureAwait(false);
            if (read == 0)
            {
                return false;
            }

            length += read;
        }

        if (end + 4 != length)
        {
            return false;
        }

        string? key = null;
        var upgrade = false;
        var lines = Encoding.ASCII.GetString(request, 0, end).Split("\r\n");
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0)
            {
                continue;
            }

            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            if (name.Equals("Sec-WebSocket-Key", StringComparison.OrdinalIgnoreCase))
            {
                key = value;
            }
            else if (name.Equals("Upgrade", StringComparison.OrdinalIgnoreCase))
            {
                upgrade = value.Equals("websocket", StringComparison.OrdinalIgnoreCase);
            }
        }

        if (!lines[0].StartsWith("GET ", StringComparison.Ordinal) || !upgrade || key is not { Length: > 0 and <= 64 })
        {
            await stream.WriteAsync("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(), cancellation).ConfigureAwait(false);
            return false;
        }

        var accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        var response = $"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(response), cancellation).ConfigureAwait(false);
        return true;
    }

    private async Task ReceiveLoopAsync(WebSocket socket, IPEndPoint remote)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(GalaxyConstants.MaxDatagramSize);
        try
        {
            while (socket.State == WebSocketState.Open)
            {
                var result = await socket.ReceiveAsync(buffer.AsMemory(0, GalaxyConstants.MaxDatagramSize), _stop.Token).ConfigureAwait(false);
                if (result.MessageType == WebSocketMessageType.Close || !result.EndOfMessage || result.MessageType != WebSocketMessageType.Binary)
                {
                    return;
                }

                if (result.Count == 0 || _received.Count >= MaxQueued)
                {
                    continue;
                }

                _received.Enqueue((buffer, result.Count, remote));
                _arrived.Set();
                buffer = ArrayPool<byte>.Shared.Rent(GalaxyConstants.MaxDatagramSize);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task SendLoopAsync(WebSocket socket, ChannelReader<byte[]> outgoing)
    {
        await foreach (var datagram in outgoing.ReadAllAsync(_stop.Token).ConfigureAwait(false))
        {
            await socket.SendAsync(datagram, WebSocketMessageType.Binary, endOfMessage: true, _stop.Token).ConfigureAwait(false);
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener?.Stop();
        _listener = null;
        foreach (var peer in _peers.Values)
        {
            peer.Writer.TryComplete();
        }

        while (_received.TryDequeue(out var datagram))
        {
            ArrayPool<byte>.Shared.Return(datagram.Buffer);
        }
    }
}
