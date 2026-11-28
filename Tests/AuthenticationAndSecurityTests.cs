using System.Security.Cryptography;
using Shared.Enums;
using Shared.Models;
using Shared.Security;
using Signalling.Data;
using Signalling.Services;

namespace Tests;

public sealed class AuthenticationAndSecurityTests : IDisposable
{
    private readonly string _tempRoot;

    public AuthenticationAndSecurityTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "RemoteDesktopAuthTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempRoot))
        {
            Directory.Delete(_tempRoot, recursive: true);
        }
    }

    private DeviceAuthRegistryService CreateRegistry(string dbName = "signalling.db") =>
        new(new SignallingSqliteStore(Path.Combine(_tempRoot, dbName)));

    [Fact]
    public async Task LocalDeviceIdentityStore_ProtectsPrivateKeyWithWindowsDpapiAndSignsValidPayloads()
    {
        var store = new LocalDeviceIdentityStore(_tempRoot);
        var identity = await store.GetOrCreateIdentityAsync();

        var keyPath = Path.Combine(_tempRoot, "device-identity.key.dpapi");
        Assert.True(File.Exists(keyPath));

        var protectedBytes = await File.ReadAllBytesAsync(keyPath);
        using var rawCheck = ECDsa.Create();
        Assert.ThrowsAny<CryptographicException>(() => rawCheck.ImportPkcs8PrivateKey(protectedBytes, out _));

        var payload = "verify-dpapi-signature"u8.ToArray();
        var signature = await store.SignPayloadAsync(payload);

        var ok = AuthCryptoHelper.TryVerifySignature(
            identity.PublicKeySpkiBase64,
            identity.PublicKeyThumbprint,
            payload,
            Convert.ToBase64String(signature),
            out var thumbprint,
            out var error);

        Assert.True(ok, error);
        Assert.Equal(identity.PublicKeyThumbprint, thumbprint);
    }

    [Fact]
    public async Task LocalDeviceIdentityStore_DetectsTamperedMetadata()
    {
        var store = new LocalDeviceIdentityStore(_tempRoot);
        var identity = await store.GetOrCreateIdentityAsync();

        var jsonPath = Path.Combine(_tempRoot, "device-identity.json");
        var json = await File.ReadAllTextAsync(jsonPath);
        var tamperedJson = json.Replace(identity.PublicKeyThumbprint, new string('0', 64), StringComparison.Ordinal);
        await File.WriteAllTextAsync(jsonPath, tamperedJson);

        var reloadedStore = new LocalDeviceIdentityStore(_tempRoot);
        await Assert.ThrowsAsync<CryptographicException>(() => reloadedStore.GetOrCreateIdentityAsync());
    }

    [Fact]
    public void SingleUsePairingToken_EnforcesSingleUseExpirationAndBruteForceLockout()
    {
        var now = DateTimeOffset.UtcNow;
        var code = PairingCodeHelper.GenerateFormattedCode();
        var token = new SingleUsePairingToken("tok-1", "host-1", code, now, now.AddMinutes(10));

        // Wrong attempts below threshold keep token active, then 5th wrong attempt locks it.
        for (var i = 0; i < SingleUsePairingToken.MaxFailedAttempts - 1; i++)
        {
            var fail = token.TryVerifyAndConsume("2345-6789", now.AddSeconds(5));
            Assert.False(fail.IsValid);
            Assert.Equal(PairingCodeStatus.Active, fail.ResultingStatus);
        }

        var locked = token.TryVerifyAndConsume("2345-6789", now.AddSeconds(6));
        Assert.False(locked.IsValid);
        Assert.Equal(PairingCodeStatus.Cancelled, locked.ResultingStatus);

        // Fresh token succeeds once, then rejects replay.
        var singleUse = new SingleUsePairingToken("tok-2", "host-1", code, now, now.AddMinutes(10));
        var firstUse = singleUse.TryVerifyAndConsume(code, now.AddSeconds(1));
        Assert.True(firstUse.IsValid);
        Assert.Equal(PairingCodeStatus.Used, firstUse.ResultingStatus);

        var replay = singleUse.TryVerifyAndConsume(code, now.AddSeconds(2));
        Assert.False(replay.IsValid);
        Assert.Equal(PairingCodeStatus.Used, replay.ResultingStatus);

        // Expired token rejects.
        var expiring = new SingleUsePairingToken("tok-3", "host-1", code, now, now.AddMinutes(1));
        var expiredResult = expiring.TryVerifyAndConsume(code, now.AddMinutes(2));
        Assert.False(expiredResult.IsValid);
        Assert.Equal(PairingCodeStatus.Expired, expiredResult.ResultingStatus);
    }

    [Fact]
    public async Task DeviceAuthRegistry_RegistersDevicesAndRejectsReplayOrKeyMismatch()
    {
        var registry = CreateRegistry("reg-replay.db");
        var hostStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "host"));
        var hostIdentity = await hostStore.GetOrCreateIdentityAsync();

        var challenge = registry.IssueChallenge(new AuthChallengeRequest(hostIdentity.DeviceId, "register")).Data!;
        var payload = AuthCryptoHelper.BuildChallengePayload(
            challenge.ChallengeId,
            challenge.NonceBase64,
            challenge.Purpose,
            hostIdentity.DeviceId,
            challenge.IssuedAtUtc);
        var signature = Convert.ToBase64String(await hostStore.SignPayloadAsync(payload));

        var regRequest = new DeviceRegistrationRequest(
            hostIdentity.DeviceId,
            hostIdentity.DisplayName,
            hostIdentity.Platform,
            hostIdentity.PublicKeySpkiBase64,
            challenge.ChallengeId,
            signature);

        var regResult = registry.RegisterDevice(regRequest);
        Assert.True(regResult.IsSuccess);

        // Replaying the same challenge must fail.
        var replayResult = registry.RegisterDevice(regRequest);
        Assert.False(replayResult.IsSuccess);
        Assert.Equal(401, replayResult.StatusCode);

        // Registering the same DeviceId with a different keypair must fail with 409.
        var attackerStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "attacker"));
        var attackerIdentity = await attackerStore.GetOrCreateIdentityAsync();
        var ch2 = registry.IssueChallenge(new AuthChallengeRequest(hostIdentity.DeviceId, "register")).Data!;
        var p2 = AuthCryptoHelper.BuildChallengePayload(ch2.ChallengeId, ch2.NonceBase64, ch2.Purpose, hostIdentity.DeviceId, ch2.IssuedAtUtc);
        var sig2 = Convert.ToBase64String(await attackerStore.SignPayloadAsync(p2));

        var spoofResult = registry.RegisterDevice(new DeviceRegistrationRequest(
            hostIdentity.DeviceId,
            "Spoofed",
            "Windows",
            attackerIdentity.PublicKeySpkiBase64,
            ch2.ChallengeId,
            sig2));

        Assert.False(spoofResult.IsSuccess);
        Assert.Equal(409, spoofResult.StatusCode);
    }

    [Fact]
    public async Task PairingApprovalAndRevocation_EndToEndWorkflow_EnforcesConsentAndBlocksRevokedDevices()
    {
        var registry = CreateRegistry("pairing-e2e.db");
        var hostStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "host"));
        var ctrlStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "controller"));

        var hostId = await RegisterInRegistryAsync(registry, hostStore);
        var ctrlId = await RegisterInRegistryAsync(registry, ctrlStore);

        var sessionId = "444-555-666";
        var pairingCode = PairingCodeHelper.GenerateFormattedCode();
        var now = DateTimeOffset.UtcNow;

        var openSig = await SignCommandAsync(hostStore, "open-session", sessionId, hostId.DeviceId, now);
        var openRes = registry.OpenSession(
            new OpenHostSessionRequest(sessionId, hostId.DeviceId, pairingCode, now.AddMinutes(10), now, openSig),
            now);
        Assert.True(openRes.IsSuccess);

        // Controller requests pairing with valid single-use code.
        var pairChallenge = registry.IssueChallenge(new AuthChallengeRequest(ctrlId.DeviceId, "pair"), now).Data!;
        var pairPayload = AuthCryptoHelper.BuildChallengePayload(pairChallenge.ChallengeId, pairChallenge.NonceBase64, "pair", ctrlId.DeviceId, pairChallenge.IssuedAtUtc);
        var pairSig = Convert.ToBase64String(await ctrlStore.SignPayloadAsync(pairPayload));

        var accessRes = registry.RequestAccess(
            new ControllerAccessRequest(sessionId, ctrlId.DeviceId, pairChallenge.ChallengeId, pairSig, pairingCode, RequestRemoteControl: true),
            now);
        Assert.True(accessRes.IsSuccess);
        Assert.Equal(ConnectionStatus.AwaitingApproval, accessRes.Data!.Status);
        Assert.True(accessRes.Data.PairingVerified);

        // Reusing the same pairing code must fail.
        var pairChallenge2 = registry.IssueChallenge(new AuthChallengeRequest(ctrlId.DeviceId, "pair"), now).Data!;
        var pairPayload2 = AuthCryptoHelper.BuildChallengePayload(pairChallenge2.ChallengeId, pairChallenge2.NonceBase64, "pair", ctrlId.DeviceId, pairChallenge2.IssuedAtUtc);
        var pairSig2 = Convert.ToBase64String(await ctrlStore.SignPayloadAsync(pairPayload2));
        var reuseRes = registry.RequestAccess(
            new ControllerAccessRequest(sessionId, ctrlId.DeviceId, pairChallenge2.ChallengeId, pairSig2, pairingCode, false),
            now);
        Assert.False(reuseRes.IsSuccess);
        Assert.Equal(401, reuseRes.StatusCode);

        // Host approves in View Only mode despite Controller requesting remote control.
        var decisionSig = await SignCommandAsync(hostStore, $"respond:{accessRes.Data.RequestId}:True", sessionId, hostId.DeviceId, now);
        var approveRes = registry.RespondToRequest(
            new HostApprovalDecisionRequest(sessionId, hostId.DeviceId, accessRes.Data.RequestId, Approve: true, AllowRemoteControl: false, PersistTrustedDevice: true, now, decisionSig),
            now);
        Assert.True(approveRes.IsSuccess);
        Assert.Equal(ConnectionStatus.Connected, approveRes.Data!.Status);
        Assert.Equal(RemoteControlPermission.ViewOnly, approveRes.Data.Permission);

        // Host revokes Controller device authorization -> active session terminates and future connections return 403.
        var revokeSig = await SignCommandAsync(hostStore, "revoke-device", sessionId, hostId.DeviceId, now);
        var revokeRes = registry.RevokeDevice(
            new HostSessionControlRequest(sessionId, hostId.DeviceId, ctrlId.DeviceId, now, revokeSig),
            now);
        Assert.True(revokeRes.IsSuccess);

        var pollSig = await SignCommandAsync(ctrlStore, "poll-status", sessionId, ctrlId.DeviceId, now);
        var statusAfterRevoke = registry.GetRequestStatus(sessionId, accessRes.Data.RequestId, ctrlId.DeviceId, now, pollSig, now);
        Assert.True(statusAfterRevoke.IsSuccess);
        Assert.Equal(ConnectionStatus.Terminated, statusAfterRevoke.Data!.Status);

        var ch3 = registry.IssueChallenge(new AuthChallengeRequest(ctrlId.DeviceId, "connect"), now).Data!;
        var p3 = AuthCryptoHelper.BuildChallengePayload(ch3.ChallengeId, ch3.NonceBase64, "connect", ctrlId.DeviceId, ch3.IssuedAtUtc);
        var s3 = Convert.ToBase64String(await ctrlStore.SignPayloadAsync(p3));
        var blockedRes = registry.RequestAccess(
            new ControllerAccessRequest(sessionId, ctrlId.DeviceId, ch3.ChallengeId, s3, null, false),
            now);
        Assert.False(blockedRes.IsSuccess);
        Assert.Equal(403, blockedRes.StatusCode);
    }

    [Fact]
    public async Task SessionPermissionManager_AndAuditStore_TrackPermissionsAndAuditEvents()
    {
        var permissions = new SessionPermissionManager();
        Assert.False(permissions.IsSessionActive);

        permissions.BeginAuthorizedSession("111-222-333", "ctrl-1", grantRemoteControl: false);
        Assert.True(permissions.IsSessionActive);
        Assert.Equal(RemoteControlPermission.ViewOnly, permissions.ActivePermission);

        Assert.True(permissions.GrantRemoteControl());
        Assert.Equal(RemoteControlPermission.Granted, permissions.ActivePermission);

        Assert.True(permissions.RevokeRemoteControl());
        Assert.Equal(RemoteControlPermission.Revoked, permissions.ActivePermission);

        permissions.EndSession();
        Assert.False(permissions.IsSessionActive);
        Assert.Equal(RemoteControlPermission.None, permissions.ActivePermission);

        var auditStore = new LocalSecurityAuditStore(_tempRoot);
        await auditStore.RecordAsync(new SecurityAuditEvent(
            "evt-1",
            DateTimeOffset.UtcNow,
            "DeviceRevoked",
            "Warning",
            "host-1",
            "ctrl-1",
            true,
            "Revoked controller authorization."));

        var events = await auditStore.GetEventsAsync();
        Assert.Single(events);
        Assert.Equal("DeviceRevoked", events[0].EventType);
    }

    private static async Task<DeviceIdentity> RegisterInRegistryAsync(DeviceAuthRegistryService registry, LocalDeviceIdentityStore store)
    {
        var id = await store.GetOrCreateIdentityAsync();
        var ch = registry.IssueChallenge(new AuthChallengeRequest(id.DeviceId, "register")).Data!;
        var payload = AuthCryptoHelper.BuildChallengePayload(ch.ChallengeId, ch.NonceBase64, ch.Purpose, id.DeviceId, ch.IssuedAtUtc);
        var sig = Convert.ToBase64String(await store.SignPayloadAsync(payload));
        var res = registry.RegisterDevice(new DeviceRegistrationRequest(id.DeviceId, id.DisplayName, id.Platform, id.PublicKeySpkiBase64, ch.ChallengeId, sig));
        Assert.True(res.IsSuccess, res.Message);
        return id;
    }

    private static async Task<string> SignCommandAsync(LocalDeviceIdentityStore store, string action, string sessionId, string hostDeviceId, DateTimeOffset timestampUtc)
    {
        var id = await store.GetOrCreateIdentityAsync();
        var payload = AuthCryptoHelper.BuildSessionCommandPayload(action, sessionId, hostDeviceId, timestampUtc);
        return Convert.ToBase64String(await store.SignPayloadAsync(payload));
    }
}
