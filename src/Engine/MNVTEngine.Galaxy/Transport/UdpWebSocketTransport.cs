// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Diagnostics;
using System.Net;

namespace MNVTEngine.Galaxy.Transport;

/// <summary>
/// A server's UDP socket and a WebSocket listener as one transport: desktop clients come over UDP, browser clients
/// over WebSocket (<see cref="WebSocketServerTransport"/>), and the server serves both alike.
/// </summary>
public sealed class UdpWebSocketTransport(int webSocketPort) : ITransport
{
    private readonly UdpTransport _udp = new();
    private readonly WebSocketServerTransport _webSockets = new();
    private bool _webSocketsFirst;

    /// <summary>The WebSocket listener's endpoint once bound.</summary>
    public IPEndPoint? WebSocketEndpoint { get; private set; }

    public IPEndPoint Bind(IPEndPoint local)
    {
        ArgumentNullException.ThrowIfNull(local);
        var bound = _udp.Bind(local);
        WebSocketEndpoint = _webSockets.Bind(new IPEndPoint(local.Address, webSocketPort));
        return bound;
    }

    public bool TryReceive(Span<byte> buffer, out int length, out IPEndPoint remote)
    {
        _webSocketsFirst = !_webSocketsFirst;
        return _webSocketsFirst
            ? _webSockets.TryReceive(buffer, out length, out remote) || _udp.TryReceive(buffer, out length, out remote)
            : _udp.TryReceive(buffer, out length, out remote) || _webSockets.TryReceive(buffer, out length, out remote);
    }

    public void Send(ReadOnlySpan<byte> data, IPEndPoint remote)
    {
        if (_webSockets.Owns(remote))
        {
            _webSockets.Send(data, remote);
        }
        else
        {
            _udp.Send(data, remote);
        }
    }

    public bool WaitForData(int timeoutMilliseconds)
    {
        var clock = Stopwatch.StartNew();
        do
        {
            if (_webSockets.WaitForData(0) || _udp.WaitForData(Math.Min(5, Math.Max(0, timeoutMilliseconds - (int)clock.ElapsedMilliseconds))))
            {
                return true;
            }
        }
        while (clock.ElapsedMilliseconds < timeoutMilliseconds);

        return false;
    }

    public void Dispose()
    {
        _webSockets.Dispose();
        _udp.Dispose();
    }
}
