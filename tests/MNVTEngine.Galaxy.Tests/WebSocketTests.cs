// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using MNVTEngine.Galaxy.Security;
using MNVTEngine.Galaxy.Transport;

namespace MNVTEngine.Galaxy.Tests;

/// <summary>Galaxy over WebSocket, and the managed primitives a browser client uses against the platform's a server uses.</summary>
public sealed class WebSocketTests
{
    [Fact]
    public void ManagedAndPlatformKeyAgreement_DeriveTheSameSecret()
    {
        using var managed = new ManagedKeyAgreement();
        using var platform = new PlatformKeyAgreement();

        Assert.Equal(platform.Agree(managed.PublicKey), managed.Agree(platform.PublicKey));
        Assert.Throws<CryptographicException>(() => managed.Agree([1, 2, 3]));
    }

    [Fact]
    public void ManagedAndPlatformAead_OpenEachOthersData_AndRejectATamperedTag()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        byte[] header = [1, 2, 3];
        var plaintext = "hello over the wire"u8.ToArray();
        using Aead managed = new ManagedAead(key, 16);
        using Aead platform = new PlatformAead(key, 16);

        foreach (var (seal, open) in new[] { (managed, platform), (platform, managed) })
        {
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[16];
            seal.Encrypt(nonce, plaintext, ciphertext, tag, header);
            var opened = new byte[plaintext.Length];
            Assert.True(open.TryDecrypt(nonce, ciphertext, tag, opened, header));
            Assert.Equal(plaintext, opened);

            tag[0] ^= 1;
            var rejected = new byte[plaintext.Length];
            Assert.False(open.TryDecrypt(nonce, ciphertext, tag, rejected, header));
            Assert.All(rejected, b => Assert.Equal(0, b));
        }
    }

    [Fact]
    public void ManagedHkdfAndSignatureCheck_MatchThePlatform()
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var platform = new byte[72];
        var managed = new byte[72];
        CryptoBackend.DeriveKey(secret, platform, "salt"u8, "info"u8, managed: false);
        CryptoBackend.DeriveKey(secret, managed, "salt"u8, "info"u8, managed: true);
        Assert.Equal(platform, managed);

        using var identity = GalaxyIdentity.Create();
        var signature = identity.Sign("transcript"u8);
        Assert.True(CryptoBackend.VerifySignature(identity.PublicKey, "transcript"u8, signature, managed: true));
        Assert.False(CryptoBackend.VerifySignature(identity.PublicKey, "tampered"u8, signature, managed: true));
        Assert.False(CryptoBackend.VerifySignature([0, 1], "transcript"u8, signature, managed: true));
    }

    [Fact]
    public void AWebSocketClient_AndAUdpClient_ShareOneServer()
    {
        var webSocketPort = FreeTcpPort();
        using var server = new GalaxyServer();
        using var identity = GalaxyIdentity.Create();
        int port = server.Start(0, maxClients: 8, identity, new UdpWebSocketTransport(webSocketPort)).Port;
        server.MessageReceived += (id, message) =>
        {
            Message reply = Message.Create(2);
            reply.Write("pong " + message.ReadString());
            server.Send(id, reply);
        };

        using var browser = new GalaxyClient();
        using var desktop = new GalaxyClient();
        var received = new List<string>();
        browser.MessageReceived += message => received.Add(message.ReadString());
        desktop.MessageReceived += message => received.Add(message.ReadString());

        Assert.True(browser.Connect(new Uri($"ws://127.0.0.1:{webSocketPort}/"), identity.PublicKey));
        Assert.True(desktop.Connect("127.0.0.1", port, identity.PublicKey));
        Pump(server, [browser, desktop], () => browser.State == GalaxyClientState.Connected && desktop.State == GalaxyClientState.Connected);
        Assert.Equal(2, server.Clients.Count);

        foreach (var (client, name) in new[] { (browser, "ws"), (desktop, "udp") })
        {
            Message ping = Message.Create(1);
            ping.Write(name);
            client.Send(ping);
        }

        Pump(server, [browser, desktop], () => received.Count == 2);
        Assert.Equal(["pong udp", "pong ws"], received.Order());

        browser.Disconnect();
        Pump(server, [browser, desktop], () => server.Clients.Count == 1);
        Assert.Single(server.Clients);
    }

    [Fact]
    public void TheWebSocketListener_RefusesAPlainHttpRequest()
    {
        using var transport = new WebSocketServerTransport();
        var port = transport.Bind(new IPEndPoint(IPAddress.Loopback, 0)).Port;
        using var client = new TcpClient();
        client.Connect(IPAddress.Loopback, port);
        var stream = client.GetStream();
        stream.Write("GET / HTTP/1.1\r\nHost: x\r\n\r\n"u8);
        var reply = new byte[64];
        var read = stream.Read(reply);
        Assert.StartsWith("HTTP/1.1 400", System.Text.Encoding.ASCII.GetString(reply, 0, read), StringComparison.Ordinal);
    }

    private static int FreeTcpPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static void Pump(GalaxyServer server, GalaxyClient[] clients, Func<bool> done)
    {
        var clock = Stopwatch.StartNew();
        while (!done() && clock.ElapsedMilliseconds < 5000)
        {
            server.Tick();
            foreach (var client in clients)
            {
                client.Tick();
            }

            Thread.Sleep(1);
        }

        Assert.True(done());
    }
}
