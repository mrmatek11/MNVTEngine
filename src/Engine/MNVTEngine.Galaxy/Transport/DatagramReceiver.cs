// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.Logging;

namespace MNVTEngine.Galaxy.Transport;

/// <summary>A datagram taken off the socket, with when it arrived on the receiver's clock. Its buffer is pooled.</summary>
internal readonly record struct ReceivedDatagram(byte[] Buffer, int Length, IPEndPoint Remote, long ArrivedMs);

/// <summary>Where a client takes its received datagrams from, in arrival order.</summary>
internal interface IDatagramSource : IDisposable
{
    bool TryTake(out ReceivedDatagram datagram);
}

/// <summary>
/// Reads a transport on a background thread and stamps each datagram with when it arrived, so a game client that pumps
/// once per frame still measures the round trip of the network, not of its frame rate. The caller drains
/// <see cref="TryTake"/> on its own thread; nothing else runs here. Stop it (<see cref="Dispose"/>) before disposing the transport.
/// </summary>
internal sealed partial class DatagramReceiver : IDatagramSource
{
    private const int PollMilliseconds = 10; // how long Dispose may wait for the thread
    private const int MaxQueued = 1024;      // a stalled caller (a loading frame) drops what UDP would have dropped

    private readonly ITransport _transport;
    private readonly Stopwatch _clock;
    private readonly ILogger _logger;
    private readonly ConcurrentQueue<ReceivedDatagram> _queue = new();
    private readonly Thread _thread;
    private int _queued;
    private volatile bool _stopping;

    public DatagramReceiver(ITransport transport, Stopwatch clock, ILogger logger)
    {
        (_transport, _clock, _logger) = (transport, clock, logger);
        _thread = new Thread(Run) { IsBackground = true, Name = "Galaxy receive" };
        _thread.Start();
    }

    /// <summary>The next datagram in arrival order; give it back with <see cref="Return"/> once handled.</summary>
    public bool TryTake(out ReceivedDatagram datagram)
    {
        if (!_queue.TryDequeue(out datagram))
        {
            return false;
        }

        Interlocked.Decrement(ref _queued);
        return true;
    }

    public static void Return(in ReceivedDatagram datagram) => ArrayPool<byte>.Shared.Return(datagram.Buffer);

    private void Run()
    {
        var buffer = ArrayPool<byte>.Shared.Rent(GalaxyConstants.MaxDatagramSize);
        try
        {
            while (!_stopping)
            {
                if (!_transport.WaitForData(PollMilliseconds))
                {
                    continue;
                }

                while (!_stopping && _transport.TryReceive(buffer.AsSpan(0, GalaxyConstants.MaxDatagramSize), out var length, out var remote))
                {
                    if (Volatile.Read(ref _queued) >= MaxQueued)
                    {
                        continue; // dropped, as a full socket buffer would
                    }

                    _queue.Enqueue(new ReceivedDatagram(buffer, length, remote, _clock.ElapsedMilliseconds));
                    Interlocked.Increment(ref _queued);
                    buffer = ArrayPool<byte>.Shared.Rent(GalaxyConstants.MaxDatagramSize);
                }
            }
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or ObjectDisposedException)
        {
            LogReceiveFailed(_logger, ex); // the connection then times out like a lost link
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Stops the thread (within <see cref="PollMilliseconds"/>) and returns the buffers still queued.</summary>
    public void Dispose()
    {
        _stopping = true;
        _thread.Join();
        while (TryTake(out var datagram))
        {
            Return(datagram);
        }
    }

    [LoggerMessage(EventId = 9113, Level = LogLevel.Error, Message = "The receive thread stopped: the socket failed")]
    private static partial void LogReceiveFailed(ILogger logger, Exception exception);
}
