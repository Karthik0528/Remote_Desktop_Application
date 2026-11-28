using Shared.Enums;
using Shared.Models;
using Shared.Mvvm;
using Shared.Security;

namespace Tests;

public sealed class DevicePairingAndWorkspaceTests : IDisposable
{
    private readonly string _tempRoot;

    public DevicePairingAndWorkspaceTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "RemoteDesktopTests", Guid.NewGuid().ToString("N"));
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
    public void PairingCodeHelper_GeneratesValidEightCharTokenWithoutAmbiguousChars()
    {
        var code = PairingCodeHelper.GenerateFormattedCode();

        Assert.Matches(@"^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}$", code);
        Assert.True(PairingCodeHelper.IsValid(code));
        Assert.False(PairingCodeHelper.IsValid("0O1I-L234"));
        Assert.False(PairingCodeHelper.IsValid("SHORT"));
    }

    [Fact]
    public async Task LocalDeviceIdentityStore_PersistsPermanentIdentityAcrossReads()
    {
        var store = new LocalDeviceIdentityStore(_tempRoot);

        var first = await store.GetOrCreateIdentityAsync();
        var second = await store.GetOrCreateIdentityAsync();

        Assert.Equal(first.DeviceId, second.DeviceId);
        Assert.Equal(first.PublicKeyThumbprint, second.PublicKeyThumbprint);
        Assert.Equal(64, first.PublicKeyThumbprint.Length);

        var renamed = await store.UpdateDisplayNameAsync("Workstation-01");
        Assert.Equal("Workstation-01", renamed.DisplayName);
        Assert.Equal(first.DeviceId, renamed.DeviceId);
    }

    [Fact]
    public async Task LocalTrustedDeviceStore_SupportsSavePermissionUpdateRevokeAndRemove()
    {
        var store = new LocalTrustedDeviceStore(_tempRoot);
        var device = new TrustedDevice(
            DeviceId: "device-001",
            DeviceName: "Laptop-A",
            Platform: "Windows 11",
            PublicKeyThumbprint: "ABCDEF1234567890",
            TrustState: DeviceTrustState.Trusted,
            OnlineStatus: DeviceOnlineStatus.Offline,
            AllowViewScreen: true,
            AllowRemoteInput: false,
            PairedAtUtc: DateTimeOffset.UtcNow);

        await store.SaveTrustedDeviceAsync(device);
        var loaded = await store.GetTrustedDevicesAsync();
        Assert.Single(loaded);

        var updated = await store.UpdatePermissionsAsync("device-001", allowViewScreen: true, allowRemoteInput: true);
        Assert.True(updated);
        loaded = await store.GetTrustedDevicesAsync();
        Assert.True(loaded[0].AllowRemoteInput);

        var revoked = await store.RevokeDeviceAsync("device-001");
        Assert.True(revoked);
        loaded = await store.GetTrustedDevicesAsync();
        Assert.Equal(DeviceTrustState.Revoked, loaded[0].TrustState);
        Assert.False(loaded[0].AllowViewScreen);
        Assert.False(loaded[0].AllowRemoteInput);
        Assert.NotNull(loaded[0].RevokedAtUtc);

        // Revoked device permissions cannot be re-enabled without re-pairing.
        var updateAfterRevoke = await store.UpdatePermissionsAsync("device-001", true, true);
        Assert.False(updateAfterRevoke);

        var removed = await store.RemoveDeviceAsync("device-001");
        Assert.True(removed);
        Assert.Empty(await store.GetTrustedDevicesAsync());
    }

    [Fact]
    public async Task LocalSessionHistoryStore_AddsAndClearsRecords()
    {
        var store = new LocalSessionHistoryStore(_tempRoot);
        var record = new SessionHistoryRecord(
            RecordId: Guid.NewGuid().ToString("N"),
            PeerDeviceName: "Controller-PC",
            PeerDeviceId: "peer-1",
            StartedAtUtc: DateTimeOffset.UtcNow.AddMinutes(-5),
            EndedAtUtc: DateTimeOffset.UtcNow,
            Outcome: SessionOutcome.Completed,
            HighestPermission: RemoteControlPermission.ViewOnly,
            Notes: "Sample history entry");

        await store.AddRecordAsync(record);
        var items = await store.GetHistoryAsync();
        Assert.Single(items);
        Assert.Equal("Controller-PC", items[0].PeerDeviceName);

        await store.ClearHistoryAsync();
        Assert.Empty(await store.GetHistoryAsync());
    }

    [Fact]
    public void LocalPairingWorkflowService_ValidatesLocallyAndReportsUnavailableTransport()
    {
        var service = new LocalPairingWorkflowService();
        var token = service.CreateLocalPairingToken(TimeSpan.FromMinutes(5));

        Assert.Equal(PairingCodeStatus.Active, token.Status);
        Assert.False(token.IsExpired(DateTimeOffset.UtcNow));
        Assert.True(token.IsExpired(DateTimeOffset.UtcNow.AddMinutes(6)));
        Assert.True(service.ValidatePairingCode(token.Code));
    }

    [Fact]
    public async Task LocalPairingWorkflowService_InitiatePairing_DoesNotFakeRemoteSuccess()
    {
        var service = new LocalPairingWorkflowService();
        var token = service.CreateLocalPairingToken();

        var result = await service.InitiatePairingAsync("target-device-1", token.Code);

        Assert.False(result.IsSuccess);
        Assert.True(result.IsTransportUnavailable);
    }

    [Fact]
    public async Task DeviceTrustWorkspace_InitializesIdentityDiagnosticsAndTrustCounts()
    {
        var identityStore = new LocalDeviceIdentityStore(_tempRoot);
        var trustStore = new LocalTrustedDeviceStore(_tempRoot);
        var historyStore = new LocalSessionHistoryStore(_tempRoot);
        var diagnostics = new LocalDiagnosticsService(identityStore, trustStore);

        await trustStore.SaveTrustedDeviceAsync(new TrustedDevice(
            "dev-1",
            "Peer Laptop",
            "Windows 11",
            "1122334455667788",
            DeviceTrustState.Trusted,
            DeviceOnlineStatus.Offline,
            true,
            false,
            DateTimeOffset.UtcNow));

        var workspace = new DeviceTrustWorkspace("Test", identityStore, trustStore, historyStore, diagnostics);
        await workspace.InitializeAsync();

        Assert.True(workspace.IsInitialized);
        Assert.NotNull(workspace.LocalIdentity);
        Assert.Equal(1, workspace.ActiveTrustedCount);
        Assert.Equal(0, workspace.RevokedDeviceCount);
        Assert.Contains(workspace.DiagnosticChecks, c => c.Name == "Permanent Device Identity" && c.Status == DiagnosticCheckStatus.Passed);
        Assert.Contains(workspace.DiagnosticChecks, c => c.Name == "ASP.NET Core Signalling" && c.Status == DiagnosticCheckStatus.NotConfigured);

        var revoked = await workspace.RevokeDeviceAsync("dev-1");
        Assert.True(revoked);
        Assert.Equal(0, workspace.ActiveTrustedCount);
        Assert.Equal(1, workspace.RevokedDeviceCount);
    }
}
