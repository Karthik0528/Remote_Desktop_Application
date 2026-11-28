using Shared.Enums;
using Shared.Models;
using Shared.Security;
using Shared.Services;
using Signalling.Data;
using Signalling.Services;

namespace Tests;

public sealed class PersistenceAndRestartRecoveryTests : IDisposable
{
    private readonly string _tempRoot;

    public PersistenceAndRestartRecoveryTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "RemoteDesktopSqliteTests", Guid.NewGuid().ToString("N"));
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
    public void SqliteStore_InitializesAndAppliesSchemaMigrationIdempotently()
    {
        var dbPath = Path.Combine(_tempRoot, "migration.db");
        var store = new SignallingSqliteStore(dbPath);

        store.InitializeAndMigrate();
        Assert.Equal(SignallingSqliteStore.LatestSchemaVersion, store.GetSchemaVersion());

        // Second initialization (simulated restart) keeps exact schema version cleanly.
        var restartedStore = new SignallingSqliteStore(dbPath);
        restartedStore.InitializeAndMigrate();
        Assert.Equal(SignallingSqliteStore.LatestSchemaVersion, restartedStore.GetSchemaVersion());
    }

    [Fact]
    public async Task ServerRestartRecovery_PreservesRegisteredKeysAndRevocations_WhileRequiringFreshApproval()
    {
        var dbPath = Path.Combine(_tempRoot, "restart-recovery.db");
        var hostStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "host"));
        var ctrlTrustedStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "ctrl-trusted"));
        var ctrlRevokedStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "ctrl-revoked"));
        var attackerStore = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "attacker"));

        var now = DateTimeOffset.UtcNow;

        // --- Boot 1 ---
        var boot1 = new DeviceAuthRegistryService(new SignallingSqliteStore(dbPath));
        var hostId = await RegisterAsync(boot1, hostStore);
        var trustedId = await RegisterAsync(boot1, ctrlTrustedStore);
        var revokedId = await RegisterAsync(boot1, ctrlRevokedStore);

        var session1 = "111-222-333";
        var openSig1 = await SignCommandAsync(hostStore, "open-session", session1, hostId.DeviceId, now);
        Assert.True(boot1.OpenSession(new OpenHostSessionRequest(session1, hostId.DeviceId, null, null, now, openSig1), now).IsSuccess);

        // Trusted controller gets approved in session 1.
        var reqTrusted1 = await RequestAccessAsync(boot1, ctrlTrustedStore, session1, now);
        Assert.True(reqTrusted1.IsSuccess);
        var approveSig = await SignCommandAsync(hostStore, $"respond:{reqTrusted1.Data!.RequestId}:True", session1, hostId.DeviceId, now);
        Assert.True(boot1.RespondToRequest(new HostApprovalDecisionRequest(session1, hostId.DeviceId, reqTrusted1.Data.RequestId, true, true, true, now, approveSig), now).IsSuccess);

        // Host revokes the second controller (offline/global scope without needing an active session for it).
        var revokeSig = await SignCommandAsync(hostStore, "revoke-device", "global", hostId.DeviceId, now);
        var revokeRes = boot1.RevokeDevice(new HostSessionControlRequest("global", hostId.DeviceId, revokedId.DeviceId, now, revokeSig), now);
        Assert.True(revokeRes.IsSuccess);

        // --- Boot 2 (Simulated Signalling Server Restart with same SQLite DB) ---
        var boot2 = new DeviceAuthRegistryService(new SignallingSqliteStore(dbPath));

        // 1. Registered device keys survive restart: impersonating hostId with attacker's key must return 409.
        var attackerId = await attackerStore.GetOrCreateIdentityAsync();
        var spoofChallenge = boot2.IssueChallenge(new AuthChallengeRequest(hostId.DeviceId, "register"), now).Data!;
        var spoofPayload = AuthCryptoHelper.BuildChallengePayload(spoofChallenge.ChallengeId, spoofChallenge.NonceBase64, "register", hostId.DeviceId, spoofChallenge.IssuedAtUtc);
        var spoofSig = Convert.ToBase64String(await attackerStore.SignPayloadAsync(spoofPayload));
        var spoofResult = boot2.RegisterDevice(new DeviceRegistrationRequest(hostId.DeviceId, "Spoof", "Windows", attackerId.PublicKeySpkiBase64, spoofChallenge.ChallengeId, spoofSig), now);
        Assert.False(spoofResult.IsSuccess);
        Assert.Equal(409, spoofResult.StatusCode);

        // 2. Old active session permissions did NOT survive restart: polling old session1 fails with 404.
        var oldPollSig = await SignCommandAsync(ctrlTrustedStore, "poll-status", session1, trustedId.DeviceId, now);
        var oldPoll = boot2.GetRequestStatus(session1, reqTrusted1.Data.RequestId, trustedId.DeviceId, now, oldPollSig, now);
        Assert.False(oldPoll.IsSuccess);
        Assert.Equal(404, oldPoll.StatusCode);

        // 3. Host opens a brand-new session after restart.
        var session2 = "777-888-999";
        var openSig2 = await SignCommandAsync(hostStore, "open-session", session2, hostId.DeviceId, now);
        Assert.True(boot2.OpenSession(new OpenHostSessionRequest(session2, hostId.DeviceId, null, null, now, openSig2), now).IsSuccess);

        // 4. Previously revoked controller REMAINS REVOKED after restart and on new session ID!
        var revokedAttempt = await RequestAccessAsync(boot2, ctrlRevokedStore, session2, now);
        Assert.False(revokedAttempt.IsSuccess);
        Assert.Equal(403, revokedAttempt.StatusCode);

        // 5. Previously trusted controller STILL requires fresh Host approval on the new session!
        var trustedAttempt = await RequestAccessAsync(boot2, ctrlTrustedStore, session2, now);
        Assert.True(trustedAttempt.IsSuccess);
        Assert.Equal(ConnectionStatus.AwaitingApproval, trustedAttempt.Data!.Status);
        Assert.Equal(RemoteControlPermission.None, trustedAttempt.Data.Permission);
    }

    [Fact]
    public void DeviceAuthRegistry_RateLimitsExcessiveChallengesAndUnauthenticatedStatusPolling()
    {
        var registry = new DeviceAuthRegistryService(new SignallingSqliteStore(Path.Combine(_tempRoot, "ratelimit.db")));
        var now = DateTimeOffset.UtcNow;

        for (var i = 0; i < 20; i++)
        {
            var ok = registry.IssueChallenge(new AuthChallengeRequest("dev-flood", "register"), now);
            Assert.True(ok.IsSuccess);
        }

        var throttled = registry.IssueChallenge(new AuthChallengeRequest("dev-flood", "register"), now);
        Assert.False(throttled.IsSuccess);
        Assert.Equal(429, throttled.StatusCode);

        // Unauthenticated status poll with bad signature is rejected with 401.
        var badPoll = registry.GetRequestStatus("111-222-333", "req-1", "dev-flood", now, "invalid-sig", now);
        Assert.False(badPoll.IsSuccess);
        Assert.Equal(401, badPoll.StatusCode);
    }

    [Fact]
    public async Task SignallingAuthClient_BlocksPlainHttpForNonLoopbackEndpoints()
    {
        var store = new LocalDeviceIdentityStore(Path.Combine(_tempRoot, "client"));
        var client = new SignallingAuthClient(store);

        var result = await client.RegisterDeviceAsync("http://remote.example.com:5241");

        Assert.False(result.IsSuccess);
        Assert.Contains("HTTPS is required", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<DeviceIdentity> RegisterAsync(DeviceAuthRegistryService registry, LocalDeviceIdentityStore store)
    {
        var id = await store.GetOrCreateIdentityAsync();
        var ch = registry.IssueChallenge(new AuthChallengeRequest(id.DeviceId, "register")).Data!;
        var payload = AuthCryptoHelper.BuildChallengePayload(ch.ChallengeId, ch.NonceBase64, ch.Purpose, id.DeviceId, ch.IssuedAtUtc);
        var sig = Convert.ToBase64String(await store.SignPayloadAsync(payload));
        var res = registry.RegisterDevice(new DeviceRegistrationRequest(id.DeviceId, id.DisplayName, id.Platform, id.PublicKeySpkiBase64, ch.ChallengeId, sig));
        Assert.True(res.IsSuccess, res.Message);
        return id;
    }

    private static async Task<ServiceResult<ControllerRequestStatusDto>> RequestAccessAsync(
        DeviceAuthRegistryService registry,
        LocalDeviceIdentityStore ctrlStore,
        string sessionId,
        DateTimeOffset now)
    {
        var id = await ctrlStore.GetOrCreateIdentityAsync();
        var ch = registry.IssueChallenge(new AuthChallengeRequest(id.DeviceId, "connect"), now).Data!;
        var payload = AuthCryptoHelper.BuildChallengePayload(ch.ChallengeId, ch.NonceBase64, "connect", id.DeviceId, ch.IssuedAtUtc);
        var sig = Convert.ToBase64String(await ctrlStore.SignPayloadAsync(payload));
        return registry.RequestAccess(new ControllerAccessRequest(sessionId, id.DeviceId, ch.ChallengeId, sig, null, true), now);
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
