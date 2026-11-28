using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Shared.Enums;
using Shared.Models;
using Shared.Security;
using Shared.Services;
using Shared.WebRtc;
using Signalling.Data;
using Signalling.Services;

namespace Tests;

public sealed class ConnectivityAndWebRtcTests : IDisposable
{
    private readonly string _tempRoot;

    public ConnectivityAndWebRtcTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "RemoteDesktopWebRtcTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    [Fact]
    public void TlsValidation_EnforcesStrictChainOrExplicitSha256Pin()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var pin = cert.GetCertHashString(HashAlgorithmName.SHA256);

        Assert.False(TlsValidationHttpClientFactory.ValidateCertificate(null, SslPolicyErrors.None, null));
        Assert.True(TlsValidationHttpClientFactory.ValidateCertificate(cert, SslPolicyErrors.None, null));
        Assert.False(TlsValidationHttpClientFactory.ValidateCertificate(cert, SslPolicyErrors.RemoteCertificateChainErrors, null));
        Assert.False(TlsValidationHttpClientFactory.ValidateCertificate(cert, SslPolicyErrors.RemoteCertificateNameMismatch, pin));
        Assert.False(TlsValidationHttpClientFactory.ValidateCertificate(cert, SslPolicyErrors.RemoteCertificateChainErrors, new string('A', 64)));
        Assert.True(TlsValidationHttpClientFactory.ValidateCertificate(cert, SslPolicyErrors.RemoteCertificateChainErrors, pin));
    }

    [Fact]
    public async Task LocalConnectivitySettingsStore_ProtectsTurnCredentialWithDpapi()
    {
        var store = new LocalConnectivitySettingsStore(_tempRoot);
        var settings = new ConnectivitySettings(
            SignallingServerUrl: "https://signal.example.com",
            PinnedServerCertThumbprint: new string('B', 64),
            StunServers: ["stun:stun.l.google.com:19302"],
            TurnServerUrl: "turn:relay.example.com:3478",
            TurnUsername: "relay-user",
            TurnCredential: "ephemeral-turn-secret-value");

        await store.SaveAsync(settings);

        var jsonText = await File.ReadAllTextAsync(Path.Combine(_tempRoot, "connectivity-settings.json"));
        Assert.DoesNotContain("ephemeral-turn-secret-value", jsonText, StringComparison.Ordinal);
        Assert.True(File.Exists(Path.Combine(_tempRoot, "turn-credential.dpapi")));

        var reloaded = await store.LoadAsync();
        Assert.Equal("https://signal.example.com", reloaded.SignallingServerUrl);
        Assert.Equal("relay-user", reloaded.TurnUsername);
        Assert.Equal("ephemeral-turn-secret-value", reloaded.TurnCredential);
    }

    [Theory]
    [InlineData("stun:stun.l.google.com:19302", true, "stun.l.google.com", 19302)]
    [InlineData("stuns:stun.cloudflare.com", true, "stun.cloudflare.com", 5349)]
    [InlineData("", false, "", 3478)]
    public void StunProbeClient_ParsesStunUris(string uri, bool expectedOk, string expectedHost, int expectedPort)
    {
        var ok = StunProbeClient.TryParseStunUri(uri, out var host, out var port);

        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.Equal(expectedHost, host);
            Assert.Equal(expectedPort, port);
        }
    }

    [Fact]
    public void ScreenFramePacketizer_SplitsAndReassemblesOutOfOrderChunks()
    {
        var payload = RandomNumberGenerator.GetBytes(40_000);
        var chunks = ScreenFramePacketizer.SplitFrame(10, 1920, 1080, 123456789L, payload, maxChunkPayloadBytes: 14_000);
        Assert.Equal(3, chunks.Count);

        var reassembler = new ScreenFrameReassembler();
        Assert.Null(reassembler.AddChunk(chunks[2]));
        Assert.Null(reassembler.AddChunk(chunks[0]));

        var completed = reassembler.AddChunk(chunks[1]);
        Assert.NotNull(completed);
        Assert.Equal(10u, completed.FrameId);
        Assert.Equal(1920, completed.Width);
        Assert.Equal(1080, completed.Height);
        Assert.Equal(payload, completed.JpegBytes);
    }

    [Fact]
    public async Task Registry_EnforcesPresenceTtlAndExplicitConsentBeforeWebRtcSignalling()
    {
        var registry = new DeviceAuthRegistryService(new SignallingSqliteStore(Path.Combine(_tempRoot, "signal-auth.db")));
        var hostStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "host"));
        var ctrlStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "ctrl"));

        var hostId = await RegisterAsync(registry, hostStore);
        var ctrlId = await RegisterAsync(registry, ctrlStore);

        var t0 = DateTimeOffset.UtcNow;

        // Presence heartbeat marks Host Online at t0, Offline at t0 + 20s.
        var hbSig = await SignCommandAsync(hostStore, "heartbeat", "presence", hostId.DeviceId, t0);
        Assert.True(registry.RecordHeartbeat(new DeviceHeartbeatRequest(hostId.DeviceId, false, t0, hbSig), t0).IsSuccess);

        var querySig1 = await SignCommandAsync(ctrlStore, "query-statuses", "presence", ctrlId.DeviceId, t0);
        var onlineQuery = registry.QueryDeviceStatuses(new DeviceStatusQueryRequest(ctrlId.DeviceId, [hostId.DeviceId], t0, querySig1), t0);
        Assert.True(onlineQuery.IsSuccess);
        Assert.Equal(DeviceOnlineStatus.Online, onlineQuery.Data![0].OnlineStatus);

        var tExpired = t0.AddSeconds(20);
        var querySig2 = await SignCommandAsync(ctrlStore, "query-statuses", "presence", ctrlId.DeviceId, tExpired);
        var offlineQuery = registry.QueryDeviceStatuses(new DeviceStatusQueryRequest(ctrlId.DeviceId, [hostId.DeviceId], tExpired, querySig2), tExpired);
        Assert.Equal(DeviceOnlineStatus.Offline, offlineQuery.Data![0].OnlineStatus);

        // Open session; Controller has NOT been approved yet.
        var sessionId = "999-888-777";
        var openSig = await SignCommandAsync(hostStore, "open-session", sessionId, hostId.DeviceId, t0);
        Assert.True(registry.OpenSession(new OpenHostSessionRequest(sessionId, hostId.DeviceId, null, null, t0, openSig), t0).IsSuccess);

        var unapprovedSig = await SignCommandAsync(ctrlStore, $"signal:offer:{hostId.DeviceId}", sessionId, ctrlId.DeviceId, t0);
        var unapprovedRelay = registry.RelaySignal(
            new WebRtcSignalRequest(sessionId, ctrlId.DeviceId, hostId.DeviceId, "offer", "{}", t0, unapprovedSig),
            t0);
        Assert.False(unapprovedRelay.IsSuccess);
        Assert.Equal(403, unapprovedRelay.StatusCode);

        // Controller requests access & Host explicitly approves.
        var ch = registry.IssueChallenge(new AuthChallengeRequest(ctrlId.DeviceId, "connect"), t0).Data!;
        var chPayload = AuthCryptoHelper.BuildChallengePayload(ch.ChallengeId, ch.NonceBase64, "connect", ctrlId.DeviceId, ch.IssuedAtUtc);
        var chSig = Convert.ToBase64String(await ctrlStore.SignPayloadAsync(chPayload));
        var reqRes = registry.RequestAccess(new ControllerAccessRequest(sessionId, ctrlId.DeviceId, ch.ChallengeId, chSig, null, false), t0);
        Assert.True(reqRes.IsSuccess);

        var appSig = await SignCommandAsync(hostStore, $"respond:{reqRes.Data!.RequestId}:True", sessionId, hostId.DeviceId, t0);
        Assert.True(registry.RespondToRequest(new HostApprovalDecisionRequest(sessionId, hostId.DeviceId, reqRes.Data.RequestId, true, false, true, t0, appSig), t0).IsSuccess);

        // Now WebRTC signal relay succeeds.
        var hostSignalSig = await SignCommandAsync(hostStore, $"signal:offer:{ctrlId.DeviceId}", sessionId, hostId.DeviceId, t0);
        var relayOk = registry.RelaySignal(
            new WebRtcSignalRequest(sessionId, hostId.DeviceId, ctrlId.DeviceId, "offer", "{\"type\":\"offer\"}", t0, hostSignalSig),
            t0);
        Assert.True(relayOk.IsSuccess);

        // Revoking Controller blocks subsequent signal relay with 403.
        var revSig = await SignCommandAsync(hostStore, "revoke-device", sessionId, hostId.DeviceId, t0);
        Assert.True(registry.RevokeDevice(new HostSessionControlRequest(sessionId, hostId.DeviceId, ctrlId.DeviceId, t0, revSig), t0).IsSuccess);

        var blockedSig = await SignCommandAsync(hostStore, $"signal:ice:{ctrlId.DeviceId}", sessionId, hostId.DeviceId, t0);
        var blockedRelay = registry.RelaySignal(
            new WebRtcSignalRequest(sessionId, hostId.DeviceId, ctrlId.DeviceId, "ice", "{}", t0, blockedSig),
            t0);
        Assert.False(blockedRelay.IsSuccess);
        Assert.Equal(403, blockedRelay.StatusCode);
    }

    [Fact]
    public async Task WebRtcScreenSession_EstablishesEncryptedLoopbackAndTransfersFrame()
    {
        var localOnlySettings = new ConnectivitySettings(
            "http://localhost:5241",
            null,
            StunServers: [],
            TurnServerUrl: null,
            TurnUsername: null,
            TurnCredential: null);

        using var hostRtc = new WebRtcScreenSession(localOnlySettings, isOfferer: true);
        using var ctrlRtc = new WebRtcScreenSession(localOnlySettings, isOfferer: false);

        var receivedTcs = new TaskCompletionSource<ReassembledScreenFrame>(TaskCreationOptions.RunContinuationsAsynchronously);
        ctrlRtc.OnFrameReceived += frame => receivedTcs.TrySetResult(frame);

        hostRtc.OnLocalIceCandidate += cand => ctrlRtc.AddRemoteIceCandidate(cand);
        ctrlRtc.OnLocalIceCandidate += cand => hostRtc.AddRemoteIceCandidate(cand);

        var offerJson = await hostRtc.CreateAndStartOfferAsync();
        var answerJson = await ctrlRtc.HandleRemoteSdpAsync(offerJson);
        Assert.NotNull(answerJson);
        await hostRtc.HandleRemoteSdpAsync(answerJson!);

        var deadline = DateTimeOffset.UtcNow.AddSeconds(8);
        while (!hostRtc.IsScreenChannelOpen && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(50);
        }

        Assert.True(hostRtc.IsScreenChannelOpen, "Host WebRTC DataChannel failed to open on loopback.");

        var testFrame = RandomNumberGenerator.GetBytes(24_576);
        Assert.True(hostRtc.TrySendFrame(testFrame, 1280, 720));

        var received = await receivedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1280, received.Width);
        Assert.Equal(720, received.Height);
        Assert.Equal(testFrame, received.JpegBytes);
    }

    private static async Task<DeviceIdentity> RegisterAsync(DeviceAuthRegistryService registry, LocalDeviceIdentityStore store)
    {
        var id = await store.GetOrCreateIdentityAsync();
        var ch = registry.IssueChallenge(new AuthChallengeRequest(id.DeviceId, "register")).Data!;
        var payload = AuthCryptoHelper.BuildChallengePayload(ch.ChallengeId, ch.NonceBase64, "register", id.DeviceId, ch.IssuedAtUtc);
        var sig = Convert.ToBase64String(await store.SignPayloadAsync(payload));
        var res = registry.RegisterDevice(new DeviceRegistrationRequest(id.DeviceId, id.DisplayName, id.Platform, id.PublicKeySpkiBase64, ch.ChallengeId, sig));
        Assert.True(res.IsSuccess, res.Message);
        return id;
    }

    private static async Task<string> SignCommandAsync(
        LocalDeviceIdentityStore store,
        string action,
        string sessionId,
        string deviceId,
        DateTimeOffset timestampUtc)
    {
        var payload = AuthCryptoHelper.BuildSessionCommandPayload(action, sessionId, deviceId, timestampUtc);
        return Convert.ToBase64String(await store.SignPayloadAsync(payload));
    }
}
