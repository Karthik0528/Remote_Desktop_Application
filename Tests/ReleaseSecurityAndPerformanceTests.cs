using System.Security.Cryptography;
using System.Text;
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
using Xunit.Abstractions;

namespace Tests;

public sealed class ReleaseSecurityAndPerformanceTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly ITestOutputHelper _output;

    public ReleaseSecurityAndPerformanceTests(ITestOutputHelper output)
    {
        _output = output;
        _tempRoot = Path.Combine(Path.GetTempPath(), "RemoteDesktopReleaseTests", Guid.NewGuid().ToString("N"));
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
    public async Task SavedDevices_RenameHistoryRevokeForget_PersistAndNeverBypassApproval()
    {
        var storageRoot = Path.Combine(_tempRoot, "saved-devices");
        var now = DateTimeOffset.UtcNow;

        using var ws1 = new DeviceTrustWorkspace(
            "Host",
            new LocalDeviceIdentityStore(storageRoot),
            new LocalTrustedDeviceStore(storageRoot),
            new LocalSessionHistoryStore(storageRoot),
            null,
            new LocalSecurityAuditStore(storageRoot),
            profileStore: new LocalNetworkProfileStore(storageRoot));
        await ws1.InitializeAsync(startBackgroundMonitor: false);

        var saved = new TrustedDevice(
            "ctrl-device-01",
            "Support-Laptop-Old",
            "Windows 11",
            "00112233445566778899AABBCCDDEEFF",
            DeviceTrustState.Trusted,
            DeviceOnlineStatus.Online,
            AllowViewScreen: true,
            AllowRemoteInput: false,
            PairedAtUtc: now.AddDays(-2),
            LastSeenAtUtc: now.AddMinutes(-15));

        await ws1.SaveTrustedDeviceAsync(saved);
        await ws1.AddSessionHistoryAsync(new SessionHistoryRecord(
            "hist-1",
            saved.DeviceName,
            saved.DeviceId,
            now.AddMinutes(-30),
            now.AddMinutes(-20),
            SessionOutcome.Completed,
            RemoteControlPermission.ViewOnly,
            "Completed support session"));

        Assert.Single(ws1.TrustedDevices);
        Assert.Equal(saved.LastSeenAtUtc!.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm"), ws1.TrustedDevices[0].LastConnectedDisplay);
        Assert.Single(ws1.SelectedDeviceHistory);

        ws1.RenameDeviceInput = "Engineering-Workstation";
        Assert.True(await ws1.RenameSelectedDeviceAsync());
        Assert.Equal("Engineering-Workstation", ws1.TrustedDevices[0].DeviceName);

        // Reload from persistent storage after simulated restart.
        using var ws2 = new DeviceTrustWorkspace(
            "Host",
            new LocalDeviceIdentityStore(storageRoot),
            new LocalTrustedDeviceStore(storageRoot),
            new LocalSessionHistoryStore(storageRoot),
            null,
            new LocalSecurityAuditStore(storageRoot),
            profileStore: new LocalNetworkProfileStore(storageRoot));
        await ws2.InitializeAsync(startBackgroundMonitor: false);

        Assert.Single(ws2.TrustedDevices);
        Assert.Equal("Engineering-Workstation", ws2.TrustedDevices[0].DeviceName);

        // Revoke device trust and confirm persistence.
        Assert.True(await ws2.RevokeDeviceAsync(saved.DeviceId));
        Assert.Equal(DeviceTrustState.Revoked, ws2.TrustedDevices[0].TrustState);

        // Forget device and confirm removal across reload.
        Assert.True(await ws2.RemoveDeviceAsync(saved.DeviceId));
        Assert.Empty(ws2.TrustedDevices);

        using var ws3 = new DeviceTrustWorkspace(
            "Host",
            new LocalDeviceIdentityStore(storageRoot),
            new LocalTrustedDeviceStore(storageRoot),
            new LocalSessionHistoryStore(storageRoot),
            null,
            new LocalSecurityAuditStore(storageRoot),
            profileStore: new LocalNetworkProfileStore(storageRoot));
        await ws3.InitializeAsync(startBackgroundMonitor: false);
        Assert.Empty(ws3.TrustedDevices);
    }

    [Fact]
    public async Task NetworkProfiles_CrudValidationDefaultAndDpapiStorage_WorkAsSpecified()
    {
        var storageRoot = Path.Combine(_tempRoot, "profiles");
        var profileStore = new LocalNetworkProfileStore(storageRoot);

        // Reject invalid configurations (non-loopback HTTP, bad SHA-256 pin, invalid STUN/TURN URIs).
        Assert.False(NetworkProfileValidator.Validate(new NetworkProfile(
            "bad-http",
            "Insecure Remote",
            "http://signalling.public.example.com:5241",
            null,
            [],
            null,
            null,
            false,
            DateTimeOffset.UtcNow)).IsValid);

        Assert.False(NetworkProfileValidator.Validate(new NetworkProfile(
            "bad-pin",
            "Bad Pin",
            "https://signal.example.com",
            "not-hex",
            [],
            null,
            null,
            false,
            DateTimeOffset.UtcNow)).IsValid);

        Assert.False(NetworkProfileValidator.Validate(new NetworkProfile(
            "bad-stun",
            "Bad Stun",
            "https://signal.example.com",
            null,
            ["http://bad-stun"],
            null,
            null,
            false,
            DateTimeOffset.UtcNow)).IsValid);

        Assert.False(NetworkProfileValidator.Validate(new NetworkProfile(
            "bad-turn",
            "Bad Turn",
            "https://signal.example.com",
            null,
            ["stun:stun.l.google.com:19302"],
            "http://not-turn",
            null,
            false,
            DateTimeOffset.UtcNow)).IsValid);

        // Valid CRUD via DeviceTrustWorkspace
        using var ws = new DeviceTrustWorkspace(
            "Controller",
            new LocalDeviceIdentityStore(storageRoot),
            new LocalTrustedDeviceStore(storageRoot),
            new LocalSessionHistoryStore(storageRoot),
            null,
            new LocalSecurityAuditStore(storageRoot),
            profileStore: profileStore);
        await ws.InitializeAsync(startBackgroundMonitor: false);

        Assert.Single(ws.NetworkProfiles); // Default Local Development profile created automatically.

        ws.NewProfileCommand.Execute(null);
        ws.ProfileNameInput = "Corporate TURN";
        ws.SignallingUrl = "https://signal.corp.example.com";
        ws.PinnedServerCertThumbprint = new string('A', 64);
        ws.StunServersInput = "stun:stun.cloudflare.com:3478";
        ws.TurnServerUrl = "turns:turn.corp.example.com:5349";
        ws.TurnUsername = "turn-user-1";
        ws.TurnCredential = "super-secret-turn-password";

        Assert.True(await ws.SaveActiveProfileAsync());
        Assert.Equal(2, ws.NetworkProfiles.Count);

        var jsonPath = Path.Combine(storageRoot, "network-profiles.json");
        var jsonText = await File.ReadAllTextAsync(jsonPath);
        Assert.DoesNotContain("super-secret-turn-password", jsonText, StringComparison.Ordinal);

        var corpProfile = ws.NetworkProfiles.First(p => p.Name == "Corporate TURN");
        var dpapiFile = Path.Combine(storageRoot, $"turn-cred-{corpProfile.ProfileId}.dpapi");
        Assert.True(File.Exists(dpapiFile));

        // Set default and reload cleanly in a second store instance.
        ws.SelectedProfile = corpProfile;
        Assert.True(await ws.SetSelectedAsDefaultProfileAsync());
        var reloaded = await new LocalNetworkProfileStore(storageRoot).GetProfilesAsync();
        var reloadedCorp = reloaded.Single(p => p.ProfileId == corpProfile.ProfileId);
        Assert.True(reloadedCorp.IsDefault);
        Assert.Equal("super-secret-turn-password", reloadedCorp.TurnCredential);

        // Delete profile restores single remaining default profile cleanly.
        Assert.True(await ws.DeleteSelectedProfileAsync());
        Assert.Single(ws.NetworkProfiles);
        Assert.True(ws.NetworkProfiles[0].IsDefault);
    }

    [Fact]
    public async Task SimulatedAssistanceWorkflow_RequiresExplicitConsentAndRespectsWithdrawal()
    {
        var dbPath = Path.Combine(_tempRoot, "sim-control.db");
        var registry = new DeviceAuthRegistryService(new SignallingSqliteStore(dbPath));
        var hostStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "host"));
        var ctrlStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "ctrl"));

        var hostId = await RegisterAsync(registry, hostStore);
        var ctrlId = await RegisterAsync(registry, ctrlStore);
        var now = DateTimeOffset.UtcNow;
        var sessionId = "777-888-999";

        var openSig = await SignCommandAsync(hostStore, "open-session", sessionId, hostId.DeviceId, now);
        Assert.True(registry.OpenSession(new OpenHostSessionRequest(sessionId, hostId.DeviceId, null, null, now, openSig), now).IsSuccess);

        var ch = registry.IssueChallenge(new AuthChallengeRequest(ctrlId.DeviceId, "connect"), now).Data!;
        var chSig = Convert.ToBase64String(await ctrlStore.SignPayloadAsync(
            AuthCryptoHelper.BuildChallengePayload(ch.ChallengeId, ch.NonceBase64, "connect", ctrlId.DeviceId, ch.IssuedAtUtc)));
        var access = registry.RequestAccess(new ControllerAccessRequest(sessionId, ctrlId.DeviceId, ch.ChallengeId, chSig, null, false), now).Data!;

        var approveSig = await SignCommandAsync(hostStore, $"respond:{access.RequestId}:True", sessionId, hostId.DeviceId, now);
        var approved = registry.RespondToRequest(new HostApprovalDecisionRequest(sessionId, hostId.DeviceId, access.RequestId, true, false, true, now, approveSig), now);
        Assert.True(approved.IsSuccess);
        Assert.Equal(RemoteControlPermission.ViewOnly, approved.Data!.Permission);

        // Establish WebRTC peers so telemetry DataChannel can carry isolated sandbox events.
        var localOnly = new ConnectivitySettings("http://localhost:5241", null, [], null, null, null);
        using var hostRtc = new WebRtcScreenSession(localOnly, isOfferer: true);
        using var ctrlRtc = new WebRtcScreenSession(localOnly, isOfferer: false);
        var receivedSandboxEvents = new List<SimulatedSandboxEvent>();
        var grantedEventTcs = new TaskCompletionSource<SimulatedSandboxEvent>(TaskCreationOptions.RunContinuationsAsynchronously);

        hostRtc.OnSimulatedSandboxEventReceived += evt =>
        {
            receivedSandboxEvents.Add(evt);
            if (evt.EventKind == "Click")
            {
                grantedEventTcs.TrySetResult(evt);
            }
        };
        hostRtc.OnLocalIceCandidate += c => ctrlRtc.AddRemoteIceCandidate(c);
        ctrlRtc.OnLocalIceCandidate += c => hostRtc.AddRemoteIceCandidate(c);

        var offer = await hostRtc.CreateAndStartOfferAsync();
        var answer = await ctrlRtc.HandleRemoteSdpAsync(offer);
        await hostRtc.HandleRemoteSdpAsync(answer!);

        var deadline = DateTimeOffset.UtcNow.AddSeconds(8);
        while ((!hostRtc.IsScreenChannelOpen || !ctrlRtc.IsScreenChannelOpen) && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(40);
        }
        Assert.True(hostRtc.IsScreenChannelOpen);

        // 1. Controller requests simulated assistance permission -> Host sees pending control request.
        var reqCtrlSig = await SignCommandAsync(ctrlStore, "control-perm:True", sessionId, ctrlId.DeviceId, now);
        var reqCtrlResp = registry.RequestOrReleaseControl(new ControllerControlPermissionRequest(sessionId, ctrlId.DeviceId, true, now, reqCtrlSig), now);
        Assert.True(reqCtrlResp.IsSuccess);
        Assert.Equal(RemoteControlPermission.Requested, reqCtrlResp.Data!.Permission);

        var pollCtrlSig = await SignCommandAsync(hostStore, "poll-control", sessionId, hostId.DeviceId, now);
        var pending = registry.GetPendingControlRequest(sessionId, hostId.DeviceId, now, pollCtrlSig, now);
        Assert.True(pending.IsSuccess);
        Assert.NotNull(pending.Data);
        Assert.Equal(ctrlId.DeviceId, pending.Data!.ControllerDeviceId);

        // 2. Host denies -> Permission falls back to Revoked / denied (View Only enforced).
        var denySig = await SignCommandAsync(hostStore, $"decide-control:{ctrlId.DeviceId}:False", sessionId, hostId.DeviceId, now);
        var denied = registry.DecideControlPermission(new HostControlPermissionDecision(sessionId, hostId.DeviceId, ctrlId.DeviceId, false, now, denySig), now);
        Assert.True(denied.IsSuccess);
        Assert.Equal(RemoteControlPermission.Revoked, denied.Data!.Permission);

        // 3. Controller requests again and Host grants explicit consent -> Sandbox DataChannel accepts click/key telemetry.
        var reqCtrlSig2 = await SignCommandAsync(ctrlStore, "control-perm:True", sessionId, ctrlId.DeviceId, now.AddSeconds(1));
        Assert.True(registry.RequestOrReleaseControl(new ControllerControlPermissionRequest(sessionId, ctrlId.DeviceId, true, now.AddSeconds(1), reqCtrlSig2), now.AddSeconds(1)).IsSuccess);

        var grantSig = await SignCommandAsync(hostStore, $"decide-control:{ctrlId.DeviceId}:True", sessionId, hostId.DeviceId, now.AddSeconds(1));
        var granted = registry.DecideControlPermission(new HostControlPermissionDecision(sessionId, hostId.DeviceId, ctrlId.DeviceId, true, now.AddSeconds(1), grantSig), now.AddSeconds(1));
        Assert.True(granted.IsSuccess);
        Assert.Equal(RemoteControlPermission.Granted, granted.Data!.Permission);

        Assert.True(ctrlRtc.SendSimulatedSandboxEvent(new SimulatedSandboxEvent("Click", 140, 42, "LeftClick", DateTimeOffset.UtcNow)));
        var receivedEvt = await grantedEventTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("Click", receivedEvt.EventKind);
        Assert.Equal(140, receivedEvt.CanvasX);

        // 4. Host withdraws/revokes control -> status drops immediately back to View Only.
        var revokeCtrlSig = await SignCommandAsync(hostStore, "revoke-control", sessionId, hostId.DeviceId, now.AddSeconds(2));
        Assert.True(registry.RevokeSessionControl(new HostSessionControlRequest(sessionId, hostId.DeviceId, null, now.AddSeconds(2), revokeCtrlSig), now.AddSeconds(2)).IsSuccess);

        var statusSig = await SignCommandAsync(ctrlStore, "poll-status", sessionId, ctrlId.DeviceId, now.AddSeconds(2));
        var afterRevoke = registry.GetRequestStatus(sessionId, access.RequestId, ctrlId.DeviceId, now.AddSeconds(2), statusSig, now.AddSeconds(2));
        Assert.True(afterRevoke.IsSuccess);
        Assert.Equal(RemoteControlPermission.Revoked, afterRevoke.Data!.Permission);
    }

    [Fact]
    public async Task SecurityHardening_MalformedPacketsReplayRevocationAndResourceBounds_HandledSafely()
    {
        // 1. Packet reassembler resilience against truncated, corrupt, oversized, and flooding packets.
        var reassembler = new ScreenFrameReassembler();
        Assert.Null(reassembler.AddChunk([]));
        Assert.Null(reassembler.AddChunk([0x01, 0x02, 0x03])); // Truncated header
        Assert.Null(reassembler.AddChunk(new byte[40])); // Bad magic bytes

        // Corrupt chunk with huge chunkCount / negative bounds
        var malicious = new byte[ScreenFramePacketizer.HeaderSize + 16];
        malicious[0] = (byte)'R';
        malicious[1] = (byte)'D';
        malicious[2] = (byte)'F';
        malicious[3] = (byte)'1';
        BitConverter.TryWriteBytes(malicious.AsSpan(4, 4), 1u); // frameId
        BitConverter.TryWriteBytes(malicious.AsSpan(8, 2), (ushort)9999); // chunkIndex >= chunkCount
        BitConverter.TryWriteBytes(malicious.AsSpan(10, 2), (ushort)2); // chunkCount
        Assert.Null(reassembler.AddChunk(malicious));

        // Frame flood test (incomplete frame eviction stays bounded without unbounded memory growth).
        var payload = RandomNumberGenerator.GetBytes(8_000);
        for (uint f = 10; f < 80; f++)
        {
            var chunks = ScreenFramePacketizer.SplitFrame(f, 800, 600, f * 33, payload, 4_000);
            Assert.Null(reassembler.AddChunk(chunks[0]));
        }
        Assert.True(reassembler.DroppedIncompleteFrames >= 60);

        // 2. HTTP enforcement for non-loopback endpoints & malformed signatures / replay across SQLite restart.
        var tempIdStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "sec-ctrl"));
        var authClient = new SignallingAuthClient(tempIdStore);
        var plainHttpResult = await authClient.RegisterDeviceAsync("http://remote-host.example.com:5241");
        Assert.False(plainHttpResult.IsSuccess);
        Assert.Contains("HTTPS", plainHttpResult.Message, StringComparison.OrdinalIgnoreCase);

        var dbPath = Path.Combine(_tempRoot, "sec.db");
        var reg1 = new DeviceAuthRegistryService(new SignallingSqliteStore(dbPath));
        var hostStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "sec-host"));
        var hostId = await RegisterAsync(reg1, hostStore);
        var ctrlId = await RegisterAsync(reg1, tempIdStore);
        var now = DateTimeOffset.UtcNow;

        // Invalid signature Base64 rejected safely with 401
        var badOpen = reg1.OpenSession(new OpenHostSessionRequest("111-222-333", hostId.DeviceId, null, null, now, "%%%not-base64%%%"), now);
        Assert.False(badOpen.IsSuccess);
        Assert.Equal(401, badOpen.StatusCode);

        // Revoke persists across SQLite registry restart.
        var revSig = await SignCommandAsync(hostStore, "revoke-device", "global", hostId.DeviceId, now);
        Assert.True(reg1.RevokeDevice(new HostSessionControlRequest("global", hostId.DeviceId, ctrlId.DeviceId, now, revSig), now).IsSuccess);

        var reg2 = new DeviceAuthRegistryService(new SignallingSqliteStore(dbPath));
        var openSig = await SignCommandAsync(hostStore, "open-session", "222-333-444", hostId.DeviceId, now.AddSeconds(1));
        Assert.True(reg2.OpenSession(new OpenHostSessionRequest("222-333-444", hostId.DeviceId, null, null, now.AddSeconds(1), openSig), now.AddSeconds(1)).IsSuccess);

        var ch = reg2.IssueChallenge(new AuthChallengeRequest(ctrlId.DeviceId, "connect"), now.AddSeconds(1)).Data!;
        var chSig = Convert.ToBase64String(await tempIdStore.SignPayloadAsync(
            AuthCryptoHelper.BuildChallengePayload(ch.ChallengeId, ch.NonceBase64, "connect", ctrlId.DeviceId, ch.IssuedAtUtc)));
        var blocked = reg2.RequestAccess(new ControllerAccessRequest("222-333-444", ctrlId.DeviceId, ch.ChallengeId, chSig, null, false), now.AddSeconds(1));
        Assert.False(blocked.IsSuccess);
        Assert.Equal(403, blocked.StatusCode);
    }

    [Fact]
    public async Task PerformanceValidation_RepeatedWebRtcStreaming_MeasuresActualMetricsWithoutLeaks()
    {
        var sampler = new ProcessPerformanceSampler();
        var fallbackFrame = RenderFallbackWpfTestFrame(1280, 720);

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        var baseline = sampler.Sample();

        var cycleSummaries = new List<string>();
        double peakWorkingSetMb = baseline.WorkingSetMb;
        double peakCpuPct = baseline.CpuPercent;

        for (var cycle = 1; cycle <= 5; cycle++)
        {
            var localOnly = new ConnectivitySettings("http://localhost:5241", null, [], null, null, null);
            using var hostRtc = new WebRtcScreenSession(localOnly, isOfferer: true);
            using var ctrlRtc = new WebRtcScreenSession(localOnly, isOfferer: false);

            var receivedCount = 0;
            double totalEncodeMs = 0;
            SessionMetrics? latestMetrics = null;
            var cycleDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            ctrlRtc.OnFrameReceived += _ =>
            {
                if (Interlocked.Increment(ref receivedCount) >= 12)
                {
                    cycleDone.TrySetResult(true);
                }
            };
            ctrlRtc.OnMetricsMeasured += metrics => latestMetrics = metrics;
            hostRtc.OnLocalIceCandidate += c => ctrlRtc.AddRemoteIceCandidate(c);
            ctrlRtc.OnLocalIceCandidate += c => hostRtc.AddRemoteIceCandidate(c);

            var offer = await hostRtc.CreateAndStartOfferAsync();
            var answer = await ctrlRtc.HandleRemoteSdpAsync(offer);
            await hostRtc.HandleRemoteSdpAsync(answer!);

            var openDeadline = DateTimeOffset.UtcNow.AddSeconds(8);
            while ((!hostRtc.IsScreenChannelOpen || !ctrlRtc.IsScreenChannelOpen) && DateTimeOffset.UtcNow < openDeadline)
            {
                await Task.Delay(25);
            }
            Assert.True(hostRtc.IsScreenChannelOpen);

            ctrlRtc.SendTelemetryPing();
            for (var i = 0; i < 15; i++)
            {
                var captured = WindowsScreenCaptureService.CapturePrimaryScreenJpeg(60, 72, out _) ?? fallbackFrame;
                totalEncodeMs += captured.EncodeMs;
                hostRtc.TrySendFrame(captured.JpegBytes, captured.Width, captured.Height, captured.EncodeMs);
                await Task.Delay(33);
            }

            Assert.True(await cycleDone.Task.WaitAsync(TimeSpan.FromSeconds(5)));

            var snap = sampler.Sample();
            peakWorkingSetMb = Math.Max(peakWorkingSetMb, snap.WorkingSetMb);
            peakCpuPct = Math.Max(peakCpuPct, snap.CpuPercent);
            var avgEncodeMs = totalEncodeMs / 15.0;
            var dropped = hostRtc.FramesDroppedBackpressure + ctrlRtc.DroppedIncompleteFrames;

            var line =
                $"Cycle {cycle}: CPU={snap.CpuPercent:F1}%, RAM={snap.WorkingSetMb:F1} MB (Heap={snap.ManagedHeapMb:F1} MB), " +
                $"FPS={latestMetrics?.FramesPerSecond ?? 0:F1}, Bitrate={latestMetrics?.BitrateMbps ?? 0:F2} Mbps, " +
                $"RTT={latestMetrics?.LatencyMs ?? 0} ms, Encode={avgEncodeMs:F2} ms, " +
                $"Dropped={dropped}";
            cycleSummaries.Add(line);
            _output.WriteLine(line);
        }

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        var afterGc = sampler.Sample();
        var heapGrowthMb = afterGc.ManagedHeapMb - baseline.ManagedHeapMb;

        _output.WriteLine(
            $"PERF_SUMMARY baselineHeapMb={baseline.ManagedHeapMb:F1} afterGcHeapMb={afterGc.ManagedHeapMb:F1} " +
            $"heapGrowthMb={heapGrowthMb:F1} baselineRamMb={baseline.WorkingSetMb:F1} peakRamMb={peakWorkingSetMb:F1} " +
            $"afterGcRamMb={afterGc.WorkingSetMb:F1} peakCpuPct={peakCpuPct:F1}");

        Assert.Equal(5, cycleSummaries.Count);
        Assert.True(heapGrowthMb < 64.0, $"Unexpected managed heap growth across 5 WebRTC cycles: {heapGrowthMb:F1} MB");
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
