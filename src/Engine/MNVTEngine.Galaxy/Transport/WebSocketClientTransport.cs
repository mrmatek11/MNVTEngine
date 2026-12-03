// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.WebSockets;
using System.Threading.Channels;

namespace MNVTEngine.Galaxy.Transport;

/// <summary>
/// A client's datagrams over one WebSocket (ws or wss), one binary message per datagram, for platforms without UDP
/// (browsers). The handshake, encryption and reliability above it are unchanged. Receiving and sending run as async
/// loops, without threads of their own, so it works in single-threaded WebAssembly too; a socket that fails or closes
/// stops delivering, and the connection times out as a lost UDP link would.
/// </summary>
internal sealed class WebSocketClientTransport : ITransport, IDatagramSource
{
    private const int MaxQueued = 1024;

    private readonly ClientWebSocket _socket = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentQueue<ReceivedDatagram> _received = new();
    private readonly Channel<byte[]> _outgoing = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(MaxQueued) { SingleReader = true, FullMode = BoundedChannelFullMode.DropWrite });
    private readonly IPEndPoint _remote;
    private readonly Stopwatch _clock;
    private int _disposed;

    /// <param name="remote">The endpoint received datagrams report, the one the client knows the server by.</param>
    public WebSocketClientTransport(Uri address, IPEndPoint remote, Stopwatch clock)
    {
        (_remote, _clock) = (remote, clock);
        _ = RunAsync(address);
    }

    public IPEndPoint Bind(IPEndPoint local) => local;

    public void Send(ReadOnlySpan<byte> data, IPEndPoint remote) => _outgoing.Writer.TryWrite(data.ToArray());

    public bool TryTake(out ReceivedDatagram datagram) => _received.TryDequeue(out datagram);

    public bool TryReceive(Span<byte> buffer, out int length, out IPEndPoint remote)
    {
        (length, remote) = (0, _remote);
        while (_received.TryDequeue(out var datagram))
        {
            try
            {
                if (datagram.Length <= buffer.Length)
                {
                    datagram.Buffer.AsSpan(0, datagram.Length).CopyTo(buffer);
                    length = datagram.Length;
                    return true;
                }
            }
            finally
            {
                DatagramReceiver.Return(datagram);
            }
        }

        return false;
    }

    public bool WaitForData(int timeoutMilliseconds) => !_received.IsEmpty;

    private async Task RunAsync(Uri address)
    {
        try
        {
            await _socket.ConnectAsync(address, _stop.Token).ConfigureAwait(false);
            var sending = SendLoopAsync();
            await ReceiveLoopAsync().ConfigureAwait(false);
            _outgoing.Writer.TryComplete();
            await sending.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or ObjectDisposedException or InvalidOperationException)
        {
            _outgoing.Writer.TryComplete();
        }
    }

    private async Task ReceiveLoopAsync()
    {
        var buffer = ArrayPool<byte>.Shared.Rent(GalaxyConstants.MaxDatagramSize);
        try
        {
            while (_socket.State == WebSocketState.Open)
            {
                var length = 0;
                var oversized = false;
                ValueWebSocketReceiveResult result;
                do
                {
                    var room = buffer.AsMemory(Math.Min(length, GalaxyConstants.MaxDatagramSize), GalaxyConstants.MaxDatagramSize - Math.Min(length, GalaxyConstants.MaxDatagramSize));
                    if (room.IsEmpty)
                    {
                        oversized = true;
                        room = buffer.AsMemory(0, GalaxyConstants.MaxDatagramSize);
                    }

                    result = await _socket.ReceiveAsync(room, _stop.Token).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close)
                    {
                        return;
                    }

                    length += result.Count;
                }
                while (!result.EndOfMessage);

                if (oversized || length == 0 || result.MessageType != WebSocketMessageType.Binary || _received.Count >= MaxQueued)
                {
                    continue;
                }

                _received.Enqueue(new ReceivedDatagram(buffer, length, _remote, _clock.ElapsedMilliseconds));
                buffer = ArrayPool<byte>.Shared.Rent(GalaxyConstants.MaxDatagramSize);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task SendLoopAsync()
    {
        await foreach (var datagram in _outgoing.Reader.ReadAllAsync(_stop.Token).ConfigureAwait(false))
        {
            await _socket.SendAsync(datagram, WebSocketMessageType.Binary, endOfMessage: true, _stop.Token).ConfigureAwait(false);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _stop.Cancel();
        _outgoing.Writer.TryComplete();
        _socket.Abort();
        _socket.Dispose();
        while (_received.TryDequeue(out var datagram))
        {
            DatagramReceiver.Return(datagram);
        }
    }
}
