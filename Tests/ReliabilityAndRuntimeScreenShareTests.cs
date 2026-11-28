using System.IO;
using System.Security.Cryptography;
using System.Windows.Media.Imaging;
using Host.Services;
using Shared.Diagnostics;
using Shared.Enums;
using Shared.Models;
using Shared.Mvvm;
using Shared.Security;
using Shared.Services;
using Shared.WebRtc;
using Signalling.Data;
using Signalling.Services;

namespace Tests;

public sealed class ReliabilityAndRuntimeScreenShareTests : IDisposable
{
    private readonly string _tempRoot;

    public ReliabilityAndRuntimeScreenShareTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "RemoteDesktopReliabilityTests", Guid.NewGuid().ToString("N"));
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
    public void ProcessPerformanceSampler_MeasuresRealCpuAndMemory()
    {
        var sampler = new ProcessPerformanceSampler();
        // Perform brief measurable work.
        var buffer = new byte[1024 * 256];
        RandomNumberGenerator.Fill(buffer);

        var snapshot = sampler.Sample();

        Assert.InRange(snapshot.CpuPercent, 0.0, 100.0);
        Assert.True(snapshot.WorkingSetMb > 1.0);
        Assert.True(snapshot.ManagedHeapMb > 0.1);
    }

    [Fact]
    public void ScreenFrameReassembler_EvictsIncompleteFramesUnderPacketLoss()
    {
        var reassembler = new ScreenFrameReassembler();
        var payload = RandomNumberGenerator.GetBytes(30_000);

        // Send only chunk 0 (never chunk 1/2) for 8 consecutive frame IDs to simulate loss.
        for (uint frameId = 1; frameId <= 8; frameId++)
        {
            var chunks = ScreenFramePacketizer.SplitFrame(frameId, 1280, 720, frameId * 100, payload, 12_000);
            Assert.Null(reassembler.AddChunk(chunks[0]));
        }

        Assert.True(reassembler.DroppedIncompleteFrames >= 4);
    }

    [Fact]
    public async Task LocalWorkspace_RecoversSavedIdentityAndTrustedDevicesAfterRestart()
    {
        var storageRoot = Path.Combine(_tempRoot, "host-app");
        var identityStore1 = new LocalDeviceIdentityStore(storageRoot);
        var trustStore1 = new LocalTrustedDeviceStore(storageRoot);
        var historyStore1 = new LocalSessionHistoryStore(storageRoot);
        var auditStore1 = new LocalSecurityAuditStore(storageRoot);
        var connStore1 = new LocalConnectivitySettingsStore(storageRoot);

        using var ws1 = new DeviceTrustWorkspace("Host", identityStore1, trustStore1, historyStore1, null, auditStore1, null, connStore1);
        await ws1.InitializeAsync(startBackgroundMonitor: false);

        var savedId = ws1.LocalIdentity!.DeviceId;
        var savedThumbprint = ws1.LocalIdentity.PublicKeyThumbprint;

        await ws1.SaveTrustedDeviceAsync(new TrustedDevice(
            "ctrl-device-99",
            "Controller-Laptop",
            "Windows 11",
            "AABBCCDDEEFF001122334455",
            DeviceTrustState.Trusted,
            DeviceOnlineStatus.Offline,
            true,
            false,
            DateTimeOffset.UtcNow));

        // Simulate full application restart with fresh store instances pointing to same disk folder.
        var identityStore2 = new LocalDeviceIdentityStore(storageRoot);
        var trustStore2 = new LocalTrustedDeviceStore(storageRoot);
        var historyStore2 = new LocalSessionHistoryStore(storageRoot);
        var auditStore2 = new LocalSecurityAuditStore(storageRoot);
        var connStore2 = new LocalConnectivitySettingsStore(storageRoot);

        using var ws2 = new DeviceTrustWorkspace("Host", identityStore2, trustStore2, historyStore2, null, auditStore2, null, connStore2);
        await ws2.InitializeAsync(startBackgroundMonitor: false);

        Assert.Equal(savedId, ws2.LocalIdentity!.DeviceId);
        Assert.Equal(savedThumbprint, ws2.LocalIdentity.PublicKeyThumbprint);
        Assert.Single(ws2.TrustedDevices);
        Assert.Equal("ctrl-device-99", ws2.TrustedDevices[0].DeviceId);
    }

    [Fact]
    public async Task RuntimeScreenCapture_AndWebRtcStreaming_RequiresFreshApprovalAfterTermination()
    {
        var registry = new DeviceAuthRegistryService(new SignallingSqliteStore(Path.Combine(_tempRoot, "runtime.db")));
        var hostStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "host"));
        var ctrlStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "ctrl"));

        var hostId = await RegisterAsync(registry, hostStore);
        var ctrlId = await RegisterAsync(registry, ctrlStore);

        var sessionId = "555-666-777";
        var now = DateTimeOffset.UtcNow;
        var openSig = await SignCommandAsync(hostStore, "open-session", sessionId, hostId.DeviceId, now);
        Assert.True(registry.OpenSession(new OpenHostSessionRequest(sessionId, hostId.DeviceId, null, null, now, openSig), now).IsSuccess);

        // Controller requests access -> must wait for explicit Host approval.
        var ch1 = registry.IssueChallenge(new AuthChallengeRequest(ctrlId.DeviceId, "connect"), now).Data!;
        var ch1Payload = AuthCryptoHelper.BuildChallengePayload(ch1.ChallengeId, ch1.NonceBase64, "connect", ctrlId.DeviceId, ch1.IssuedAtUtc);
        var ch1Sig = Convert.ToBase64String(await ctrlStore.SignPayloadAsync(ch1Payload));
        var access1 = registry.RequestAccess(new ControllerAccessRequest(sessionId, ctrlId.DeviceId, ch1.ChallengeId, ch1Sig, null, false), now);
        Assert.True(access1.IsSuccess);
        Assert.Equal(ConnectionStatus.AwaitingApproval, access1.Data!.Status);

        var approveSig = await SignCommandAsync(hostStore, $"respond:{access1.Data.RequestId}:True", sessionId, hostId.DeviceId, now);
        Assert.True(registry.RespondToRequest(new HostApprovalDecisionRequest(sessionId, hostId.DeviceId, access1.Data.RequestId, true, false, true, now, approveSig), now).IsSuccess);

        // Capture real Windows desktop frame via BitBlt when running on an unlocked interactive desktop;
        // if the test runner desktop is locked/non-interactive (Win32 error 5), verify BitBlt respects the
        // OS security boundary and encode a real WPF DrawingVisual frame to exercise the full WebRTC pipeline.
        var captured = WindowsScreenCaptureService.CapturePrimaryScreenJpeg(50, 72, out var captureErr);
        if (captured is null)
        {
            Assert.Contains("security boundary", captureErr ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            captured = RenderFallbackWpfTestFrame(640, 360);
        }

        Assert.True(captured.JpegBytes.Length > 1000);
        Assert.True(captured.Width > 0 && captured.Height > 0);

        // Stream real captured frames over encrypted SIPSorcery WebRTC loopback.
        var localOnly = new ConnectivitySettings("http://localhost:5241", null, [], null, null, null);
        using var hostRtc = new WebRtcScreenSession(localOnly, isOfferer: true);
        using var ctrlRtc = new WebRtcScreenSession(localOnly, isOfferer: false);

        var decodedFrames = 0;
        var frameTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        ctrlRtc.OnFrameReceived += frame =>
        {
            using var ms = new MemoryStream(frame.JpegBytes, writable: false);
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.StreamSource = ms;
            bmp.EndInit();
            bmp.Freeze();

            if (bmp.PixelWidth == captured.Width && bmp.PixelHeight == captured.Height)
            {
                if (Interlocked.Increment(ref decodedFrames) >= 3)
                {
                    frameTcs.TrySetResult(true);
                }
            }
        };

        hostRtc.OnLocalIceCandidate += c => ctrlRtc.AddRemoteIceCandidate(c);
        ctrlRtc.OnLocalIceCandidate += c => hostRtc.AddRemoteIceCandidate(c);

        var offer = await hostRtc.CreateAndStartOfferAsync();
        var answer = await ctrlRtc.HandleRemoteSdpAsync(offer);
        await hostRtc.HandleRemoteSdpAsync(answer!);

        var deadline = DateTimeOffset.UtcNow.AddSeconds(8);
        while (!hostRtc.IsScreenChannelOpen && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(40);
        }

        Assert.True(hostRtc.IsScreenChannelOpen);

        for (var i = 0; i < 4; i++)
        {
            var frame = WindowsScreenCaptureService.CapturePrimaryScreenJpeg(50, 72, out _) ?? captured;
            Assert.True(hostRtc.TrySendFrame(frame.JpegBytes, frame.Width, frame.Height, frame.EncodeMs));
            await Task.Delay(50);
        }

        Assert.True(await frameTcs.Task.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(hostRtc.FramesSent >= 3);

        // Host terminates session immediately -> WebRTC stops and Controller requires fresh approval on new session.
        var termSig = await SignCommandAsync(hostStore, "terminate-session", sessionId, hostId.DeviceId, now);
        Assert.True(registry.TerminateSession(new HostSessionControlRequest(sessionId, hostId.DeviceId, null, now, termSig), now).IsSuccess);
        hostRtc.Dispose();
        ctrlRtc.Dispose();

        var pollSig = await SignCommandAsync(ctrlStore, "poll-status", sessionId, ctrlId.DeviceId, now);
        var afterTerm = registry.GetRequestStatus(sessionId, access1.Data.RequestId, ctrlId.DeviceId, now, pollSig, now);
        Assert.True(afterTerm.IsSuccess);
        Assert.Equal(ConnectionStatus.Terminated, afterTerm.Data!.Status);

        // Host opens a fresh session; previously trusted Controller STILL requires fresh Host approval.
        var session2 = "555-666-778";
        var openSig2 = await SignCommandAsync(hostStore, "open-session", session2, hostId.DeviceId, now);
        Assert.True(registry.OpenSession(new OpenHostSessionRequest(session2, hostId.DeviceId, null, null, now, openSig2), now).IsSuccess);

        var ch2 = registry.IssueChallenge(new AuthChallengeRequest(ctrlId.DeviceId, "connect"), now).Data!;
        var ch2Payload = AuthCryptoHelper.BuildChallengePayload(ch2.ChallengeId, ch2.NonceBase64, "connect", ctrlId.DeviceId, ch2.IssuedAtUtc);
        var ch2Sig = Convert.ToBase64String(await ctrlStore.SignPayloadAsync(ch2Payload));
        var resumeAttempt = registry.RequestAccess(new ControllerAccessRequest(session2, ctrlId.DeviceId, ch2.ChallengeId, ch2Sig, null, false), now);

        Assert.True(resumeAttempt.IsSuccess);
        Assert.Equal(ConnectionStatus.AwaitingApproval, resumeAttempt.Data!.Status);
        Assert.Equal(RemoteControlPermission.None, resumeAttempt.Data.Permission);
    }

    private static CapturedScreenFrame RenderFallbackWpfTestFrame(int width, int height)
    {
        var visual = new System.Windows.Media.DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            dc.DrawRectangle(System.Windows.Media.Brushes.DarkSlateBlue, null, new System.Windows.Rect(0, 0, width, height));
            dc.DrawEllipse(System.Windows.Media.Brushes.DeepSkyBlue, null, new System.Windows.Point(width / 2.0, height / 2.0), 80, 80);
        }

        var rtb = new RenderTargetBitmap(width, height, 96, 96, System.Windows.Media.PixelFormats.Pbgra32);
        rtb.Render(visual);
        rtb.Freeze();

        var encoder = new JpegBitmapEncoder { QualityLevel = 75 };
        encoder.Frames.Add(BitmapFrame.Create(rtb));
        using var ms = new MemoryStream();
        encoder.Save(ms);
        return new CapturedScreenFrame(ms.ToArray(), width, height, 1.0);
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
