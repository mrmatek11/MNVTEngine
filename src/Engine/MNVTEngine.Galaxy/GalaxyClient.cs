// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using MNVTEngine.Galaxy.Security;
using MNVTEngine.Galaxy.Transport;

namespace MNVTEngine.Galaxy;

/// <summary>The state of a <see cref="GalaxyClient"/>.</summary>
public enum GalaxyClientState
{
    Disconnected,
    Connecting,
    Connected,
}

/// <summary>
/// A game client's end of a Galaxy connection to one server. Call <see cref="Connect"/>, then <see cref="Tick"/> once
/// per frame to pump the socket, and <see cref="Send"/> to send messages. All work happens on the calling thread,
/// except one background thread that only takes datagrams off the socket and notes when they arrived (so the round trip
/// is the network's, not the frame rate's). A received <see cref="Message"/> is valid only for the duration of the
/// <see cref="MessageReceived"/> handler and is recycled afterwards.
/// </summary>
public sealed partial class GalaxyClient : IDisposable
{
    private const int ConnectResendMilliseconds = 250;
    private const int ConnectTimeoutMilliseconds = 5000;

    private static readonly List<GalaxyClient> Live = [];
    private readonly ILogger _logger;
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly List<Message> _inbound = [];

    private ITransport? _transport;
    private IDatagramSource? _receiver;
    private IPEndPoint? _server;
    private KeyAgreement? _keyExchange;
    private byte[] _clientPublicKey = [];
    private byte[] _pinnedServerKey = [];
    private byte[] _cookie = [];
    private byte[] _connectRequest = [];
    private Connection? _connection;
    private long _connectStartedMs;
    private long _lastConnectSendMs;

    public GalaxyClient(ILogger<GalaxyClient>? logger = null) => _logger = logger ?? NullLogger<GalaxyClient>.Instance;

    /// <summary>Raised once the handshake completes and messages can flow.</summary>
    public event Action? Connected;

    /// <summary>Raised when the connection ends, with the reason.</summary>
    public event Action<DisconnectReason>? Disconnected;

    /// <summary>Raised for each application message from the server.</summary>
    public event Action<Message>? MessageReceived;

    public GalaxyClientState State { get; private set; } = GalaxyClientState.Disconnected;

    /// <summary>The smoothed round trip to the server in milliseconds; null until measured (within a second of connecting).</summary>
    public double? RoundTripMs => _connection?.Timing.RoundTripMs;

    /// <summary>Traffic and packet loss of the connection; null while not connected.</summary>
    public LinkStats? Link => _connection?.Stats;

    /// <summary>The server's address while connected.</summary>
    public IPEndPoint? Server => _connection?.Remote;

    /// <summary>The clients of this process connected now (a snapshot), for diagnostics such as the debug overlay.</summary>
    public static IReadOnlyList<GalaxyClient> ConnectedClients
    {
        get
        {
            lock (Live)
            {
                return [.. Live];
            }
        }
    }

    /// <summary>The server's UTC time minus this machine's, in milliseconds; null until measured.</summary>
    public double? ServerClockOffsetMs => _connection?.Timing.ClockOffsetMs;

    /// <summary>The server's UTC time now, in Unix milliseconds (this machine's clock plus the measured offset); null until measured.</summary>
    public long? ServerUnixTimeMs => ServerClockOffsetMs is { } offset ? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + (long)Math.Round(offset) : null;

    /// <summary>Begins connecting to <paramref name="host"/>:<paramref name="port"/>. Pass the server's pinned
    /// identity public key (<see cref="GalaxyIdentity.PublicKey"/>) to require the server to prove it — the connection
    /// is refused if the signature or key does not match, which defeats a man-in-the-middle. Returns false if the host
    /// cannot be resolved. In a browser, which has no UDP, this connects over WebSocket instead: <c>wss://host:port/</c>
    /// (<c>ws://</c> for this machine), see <see cref="Connect(Uri, ReadOnlySpan{byte})"/>.</summary>
    public bool Connect(string host, int port, ReadOnlySpan<byte> pinnedServerKey = default)
    {
        ArgumentNullException.ThrowIfNull(host);
        if (OperatingSystem.IsBrowser())
        {
            var local = host == "localhost" || (IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address));
            return Connect(new UriBuilder(local ? "ws" : "wss", host, port, "/").Uri, pinnedServerKey);
        }

        if (!TryResolve(host, port, out IPEndPoint? server))
        {
            return false;
        }

        Reset();
        var transport = new UdpTransport();
        transport.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
        _transport = transport;
        _receiver = new DatagramReceiver(transport, _clock, _logger);
        Begin(server!, pinnedServerKey);
        return true;
    }

    /// <summary>Begins connecting over WebSocket (<c>ws://</c> or <c>wss://</c>) to a server that listens for it
    /// (<see cref="Transport.WebSocketServerTransport"/>): the same handshake, encryption and messages as over UDP, one
    /// datagram per WebSocket message. For platforms without UDP (browsers), or networks that block it.</summary>
    public bool Connect(Uri address, ReadOnlySpan<byte> pinnedServerKey = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (!address.IsAbsoluteUri || address.Scheme is not ("ws" or "wss"))
        {
            throw new ArgumentException("A WebSocket address (ws:// or wss://) is required.", nameof(address));
        }

        Reset();
        var server = new IPEndPoint(IPAddress.TryParse(address.Host, out var ip) ? ToV6(ip) : IPAddress.IPv6None, address.Port);
        var transport = new WebSocketClientTransport(address, server, _clock);
        _transport = transport;
        _receiver = transport;
        Begin(server, pinnedServerKey);
        return true;
    }

    private void Begin(IPEndPoint server, ReadOnlySpan<byte> pinnedServerKey)
    {
        _server = server;
        _pinnedServerKey = pinnedServerKey.ToArray();
        _cookie = [];
        _keyExchange = SessionCrypto.CreateKeyExchange(out _clientPublicKey);
        BuildConnectRequest();

        State = GalaxyClientState.Connecting;
        _connectStartedMs = _clock.ElapsedMilliseconds;
        _lastConnectSendMs = _connectStartedMs - ConnectResendMilliseconds; // So the first Tick sends immediately.
    }

    private void BuildConnectRequest()
    {
        byte[] request = new byte[GalaxyConstants.MaxDatagramSize];
        int length = HandshakePackets.BuildConnectRequest(request, _clientPublicKey, _cookie);
        _connectRequest = request[..length];
    }

    /// <summary>Sends a message to the server. Ignored unless connected.</summary>
    public void Send(Message message, DeliveryMethod method = DeliveryMethod.Reliable)
    {
        ArgumentNullException.ThrowIfNull(message);
        _connection?.Send(message, method, _clock.ElapsedMilliseconds);
    }

    /// <summary>Pumps the socket and timers. Call once per frame.</summary>
    public void Tick()
    {
        if (_transport is null || State == GalaxyClientState.Disconnected)
        {
            return;
        }

        long now = _clock.ElapsedMilliseconds;
        PumpReceive();

        if (State == GalaxyClientState.Connecting)
        {
            if (now - _connectStartedMs >= ConnectTimeoutMilliseconds)
            {
                End(DisconnectReason.Timeout);
            }
            else if (now - _lastConnectSendMs >= ConnectResendMilliseconds)
            {
                _transport.Send(_connectRequest, _server!);
                _lastConnectSendMs = now;
            }
        }
        else if (State == GalaxyClientState.Connected && _connection is not null && !_connection.Tick(now))
        {
            End(DisconnectReason.Timeout);
        }
    }

    /// <summary>Handles what arrived since the last tick, each at its arrival time (a pong's round trip ends when it arrived).</summary>
    private void PumpReceive()
    {
        for (int i = 0; i < 256 && _receiver!.TryTake(out ReceivedDatagram datagram); i++)
        {
            try
            {
                if (datagram.Length >= 1 && datagram.Remote.Equals(_server))
                {
                    HandleDatagram(datagram.Buffer.AsSpan(0, datagram.Length), datagram.ArrivedMs);
                }
            }
            finally
            {
                DatagramReceiver.Return(datagram);
            }

            if (State == GalaxyClientState.Disconnected)
            {
                return;
            }
        }
    }

    private void HandleDatagram(ReadOnlySpan<byte> datagram, long now)
    {
        switch ((PacketType)datagram[0])
        {
            case PacketType.ConnectChallenge when State == GalaxyClientState.Connecting:
                OnChallenge(datagram, now);
                break;

            case PacketType.ConnectAccept when State == GalaxyClientState.Connecting:
                OnAccept(datagram, now);
                break;

            case PacketType.ConnectReject when State == GalaxyClientState.Connecting:
                LogRejected(_logger, datagram.Length >= 2 ? (RejectReason)datagram[1] : RejectReason.None);
                End(DisconnectReason.Rejected);
                break;

            case PacketType.Payload when State == GalaxyClientState.Connected:
                OnPayload(datagram, now);
                break;

            default:
                break;
        }
    }

    private void OnChallenge(ReadOnlySpan<byte> datagram, long now)
    {
        if (!HandshakePackets.TryParseChallenge(datagram, out byte[] cookie))
        {
            return;
        }

        _cookie = cookie;
        BuildConnectRequest();
        _transport!.Send(_connectRequest, _server!);
        _lastConnectSendMs = now;
    }

    private void OnAccept(ReadOnlySpan<byte> datagram, long now)
    {
        if (!HandshakePackets.TryParseAccept(datagram, out uint connectionId, out byte[] serverPublicKey, out byte[] identityPublicKey, out byte[] signature))
        {
            return;
        }

        if (_pinnedServerKey.Length > 0 && !VerifyServerIdentity(identityPublicKey, serverPublicKey, signature))
        {
            LogServerIdentityRejected(_logger);
            End(DisconnectReason.ProtocolError);
            return;
        }

        SessionCrypto crypto;
        try
        {
            crypto = SessionCrypto.Derive(_keyExchange!, serverPublicKey, _clientPublicKey, serverPublicKey, isServer: false);
        }
        catch (CryptographicException ex)
        {
            LogHandshakeFailed(_logger, ex);
            End(DisconnectReason.ProtocolError);
            return;
        }

        _connection = new Connection(connectionId, _server!, _transport!, crypto, now, _logger);
        lock (Live)
        {
            Live.Add(this);
        }
        _keyExchange!.Dispose();
        _keyExchange = null;
        State = GalaxyClientState.Connected;
        Connected?.Invoke();
    }

    private bool VerifyServerIdentity(byte[] identityPublicKey, byte[] serverPublicKey, byte[] signature)
    {
        if (identityPublicKey.Length == 0 || signature.Length == 0 || !CryptographicOperations.FixedTimeEquals(identityPublicKey, _pinnedServerKey))
        {
            return false;
        }

        byte[] transcript = new byte[_clientPublicKey.Length + serverPublicKey.Length];
        _clientPublicKey.CopyTo(transcript, 0);
        serverPublicKey.CopyTo(transcript, _clientPublicKey.Length);
        return GalaxyIdentity.Verify(identityPublicKey, transcript, signature);
    }

    private void OnPayload(ReadOnlySpan<byte> datagram, long now)
    {
        _connection!.Receive(datagram, now, _inbound, out bool remoteClosed);
        foreach (Message message in _inbound)
        {
            MessageReceived?.Invoke(message);
            message.Release();
        }

        _inbound.Clear();
        if (remoteClosed)
        {
            End(DisconnectReason.RemoteRequest);
        }
    }

    /// <summary>Disconnects from the server, telling it best-effort.</summary>
    public void Disconnect()
    {
        if (State == GalaxyClientState.Connected)
        {
            _connection?.SendDisconnect(_clock.ElapsedMilliseconds);
        }

        if (State != GalaxyClientState.Disconnected)
        {
            End(DisconnectReason.LocalRequest);
        }
    }

    private void End(DisconnectReason reason)
    {
        Reset();
        State = GalaxyClientState.Disconnected;
        Disconnected?.Invoke(reason);
    }

    private void Reset()
    {
        lock (Live)
        {
            Live.Remove(this);
        }

        _connection?.Dispose();
        _connection = null;
        _keyExchange?.Dispose();
        _keyExchange = null;
        _receiver?.Dispose(); // stopped before its socket closes
        _receiver = null;
        _transport?.Dispose();
        _transport = null;
        _server = null;
        foreach (Message message in _inbound)
        {
            message.Release();
        }

        _inbound.Clear();
    }

    private static bool TryResolve(string host, int port, out IPEndPoint? endpoint)
    {
        endpoint = null;
        if (IPAddress.TryParse(host, out IPAddress? address))
        {
            endpoint = new IPEndPoint(ToV6(address), port);
            return true;
        }

        try
        {
            IPAddress[] addresses = Dns.GetHostAddresses(host);
            if (addresses.Length == 0)
            {
                return false;
            }

            endpoint = new IPEndPoint(ToV6(addresses[0]), port);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    // The client's socket is dual-stack IPv6, so it reports an IPv4 server's datagrams with a v6-mapped source
    // address. Storing the server endpoint in the same form makes the source check match.
    private static IPAddress ToV6(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork ? address.MapToIPv6() : address;

    public void Dispose() => Reset();

    [LoggerMessage(EventId = 9110, Level = LogLevel.Information, Message = "Connection refused by the server: {Reason}")]
    private static partial void LogRejected(ILogger logger, RejectReason reason);

    [LoggerMessage(EventId = 9111, Level = LogLevel.Error, Message = "The handshake failed while deriving session keys")]
    private static partial void LogHandshakeFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 9112, Level = LogLevel.Error, Message = "Rejecting the server: its identity key or signature does not match the pinned key (possible man-in-the-middle)")]
    private static partial void LogServerIdentityRejected(ILogger logger);
}
