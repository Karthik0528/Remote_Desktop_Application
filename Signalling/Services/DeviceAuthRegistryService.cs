using System.Collections.Concurrent;
using System.Security.Cryptography;
using Shared.Enums;
using Shared.Models;
using Shared.Security;
using Signalling.Data;

namespace Signalling.Services;

public sealed record ServiceResult<T>(bool IsSuccess, int StatusCode, string Message, T? Data = default);

/// <summary>
/// Server-authoritative coordinator for cryptographic device registration, challenge-response auth,
/// single-use expiring pairing codes, explicit host consent, and persistent device revocations.
/// Device identities and revocations are persisted in SQLite; challenges and active session
/// permissions remain strictly ephemeral in memory so restarts always require fresh host approval.
/// </summary>
public sealed class DeviceAuthRegistryService
{
    private static readonly TimeSpan ChallengeLifetime = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan CommandTimestampWindow = TimeSpan.FromMinutes(5);
    private const int MaxChallengesPerMinute = 20;
    private const int MaxAccessRequestsPerMinute = 15;

    private readonly SignallingSqliteStore _store;
    private readonly ConcurrentDictionary<string, AuthChallengeState> _challenges = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, HostSessionState> _sessions = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, Queue<DateTimeOffset>> _rateBuckets = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DeviceHeartbeatState> _heartbeats = new(StringComparer.OrdinalIgnoreCase);
    private long _signalSequence;

    public DeviceAuthRegistryService(SignallingSqliteStore? store = null)
    {
        _store = store ?? new SignallingSqliteStore();
        _store.InitializeAndMigrate();
    }

    public ServiceResult<AuthChallengeResponse> IssueChallenge(AuthChallengeRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        if (string.IsNullOrWhiteSpace(request.DeviceId) || string.IsNullOrWhiteSpace(request.Purpose))
        {
            return new ServiceResult<AuthChallengeResponse>(false, 400, "DeviceId and Purpose are required.");
        }

        var normalizedDeviceId = request.DeviceId.Trim();
        if (!TryConsumeRateLimit($"challenge:{normalizedDeviceId}", MaxChallengesPerMinute, now))
        {
            return new ServiceResult<AuthChallengeResponse>(false, 429, "Too many authentication challenge requests. Please wait before retrying.");
        }

        PruneExpiredChallenges(now);

        var challengeId = Guid.NewGuid().ToString("N");
        var nonceBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var expiresAt = now.Add(ChallengeLifetime);

        var state = new AuthChallengeState(
            challengeId,
            nonceBase64,
            request.Purpose.Trim(),
            normalizedDeviceId,
            now,
            expiresAt);

        _challenges[challengeId] = state;

        return new ServiceResult<AuthChallengeResponse>(
            true,
            200,
            "OK",
            new AuthChallengeResponse(challengeId, nonceBase64, state.Purpose, state.DeviceId, now, expiresAt));
    }

    public ServiceResult<DeviceRegistrationResult> RegisterDevice(DeviceRegistrationRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        if (string.IsNullOrWhiteSpace(request.DeviceId) || string.IsNullOrWhiteSpace(request.DisplayName))
        {
            return new ServiceResult<DeviceRegistrationResult>(false, 400, "DeviceId and DisplayName are required.");
        }

        var deviceId = request.DeviceId.Trim();
        if (!TryConsumeChallenge(request.ChallengeId, deviceId, "register", now, out var challenge, out var challengeError))
        {
            _store.AppendAuditEvent("RegisterRejected", deviceId, null, false, challengeError, now);
            return new ServiceResult<DeviceRegistrationResult>(false, 401, challengeError);
        }

        var payload = AuthCryptoHelper.BuildChallengePayload(
            challenge!.ChallengeId,
            challenge.NonceBase64,
            challenge.Purpose,
            deviceId,
            challenge.IssuedAtUtc);

        if (!AuthCryptoHelper.TryVerifySignature(
                request.PublicKeySpkiBase64,
                expectedThumbprint: null,
                payload,
                request.SignatureBase64,
                out var computedThumbprint,
                out var sigError))
        {
            var err = $"Device registration signature failed: {sigError}";
            _store.AppendAuditEvent("RegisterSignatureFailed", deviceId, null, false, err, now);
            return new ServiceResult<DeviceRegistrationResult>(false, 401, err);
        }

        var existing = _store.GetRegisteredDevice(deviceId);
        if (existing is not null &&
            !string.Equals(existing.PublicKeyThumbprint, computedThumbprint, StringComparison.OrdinalIgnoreCase))
        {
            const string conflictMsg = "Device ID is already bound to a different cryptographic public key.";
            _store.AppendAuditEvent("RegisterKeyConflict", deviceId, null, false, conflictMsg, now);
            return new ServiceResult<DeviceRegistrationResult>(false, 409, conflictMsg);
        }

        var registered = new PersistedRegisteredDevice(
            deviceId,
            request.DisplayName.Trim(),
            request.Platform.Trim(),
            request.PublicKeySpkiBase64,
            computedThumbprint,
            existing?.RegisteredAtUtc ?? now,
            now);

        _store.UpsertRegisteredDevice(registered);
        _store.AppendAuditEvent("DeviceRegistered", deviceId, null, true, $"Registered {registered.DisplayName} ({computedThumbprint[..12]}).", now);

        return new ServiceResult<DeviceRegistrationResult>(
            true,
            200,
            "Device cryptographically registered.",
            new DeviceRegistrationResult(true, registered.DeviceId, computedThumbprint, registered.RegisteredAtUtc, "Registered"));
    }

    public ServiceResult<string> OpenSession(OpenHostSessionRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(request.SessionId);
        if (!SessionIdHelper.IsValid(normalizedSession))
        {
            return new ServiceResult<string>(false, 400, "Invalid 9-digit Session ID.");
        }

        if (!VerifyDeviceCommand(request.HostDeviceId, "open-session", normalizedSession, request.TimestampUtc, request.SignatureBase64, now, out _, out var error))
        {
            return new ServiceResult<string>(false, 401, error);
        }

        var session = _sessions.AddOrUpdate(
            normalizedSession,
            _ => new HostSessionState(normalizedSession, request.HostDeviceId, now),
            (_, existing) =>
            {
                if (!string.Equals(existing.HostDeviceId, request.HostDeviceId, StringComparison.OrdinalIgnoreCase))
                {
                    return existing;
                }

                existing.IsOpen = true;
                return existing;
            });

        if (!string.Equals(session.HostDeviceId, request.HostDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<string>(false, 409, "Session ID is already owned by another Host device.");
        }

        if (!string.IsNullOrWhiteSpace(request.PairingCode))
        {
            var expires = request.PairingExpiresAtUtc ?? now.AddMinutes(10);
            session.SetPairingToken(new SingleUsePairingToken(Guid.NewGuid().ToString("N"), request.HostDeviceId, request.PairingCode, now, expires));
        }

        _store.AppendAuditEvent("HostSessionOpened", request.HostDeviceId, null, true, $"Opened session {normalizedSession}.", now);
        return new ServiceResult<string>(true, 200, $"Host session {normalizedSession} is open and awaiting authorized requests.", normalizedSession);
    }

    public ServiceResult<string> PublishPairingCode(PublishPairingCodeRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(request.SessionId);
        if (!VerifyDeviceCommand(request.HostDeviceId, "publish-pairing", normalizedSession, request.TimestampUtc, request.SignatureBase64, now, out _, out var error))
        {
            return new ServiceResult<string>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) ||
            !string.Equals(session.HostDeviceId, request.HostDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<string>(false, 404, "Active Host session not found.");
        }

        if (string.IsNullOrWhiteSpace(request.PairingCode))
        {
            session.CancelPairingToken();
            return new ServiceResult<string>(true, 200, "Active pairing code cancelled.");
        }

        if (!PairingCodeHelper.IsValid(request.PairingCode))
        {
            return new ServiceResult<string>(false, 400, "Invalid pairing code format.");
        }

        var expiresAt = request.ExpiresAtUtc ?? now.AddMinutes(10);
        session.SetPairingToken(new SingleUsePairingToken(Guid.NewGuid().ToString("N"), request.HostDeviceId, request.PairingCode, now, expiresAt));
        return new ServiceResult<string>(true, 200, "Single-use expiring pairing code published.");
    }

    public ServiceResult<ControllerRequestStatusDto> RequestAccess(ControllerAccessRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(request.SessionId);
        if (!SessionIdHelper.IsValid(normalizedSession))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 400, "Invalid 9-digit Session ID format.");
        }

        if (!TryConsumeRateLimit($"access:{request.ControllerDeviceId}", MaxAccessRequestsPerMinute, now))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 429, "Too many connection attempts. Please wait before retrying.");
        }

        var controllerDevice = _store.GetRegisteredDevice(request.ControllerDeviceId);
        if (controllerDevice is null)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 401, "Controller device is not registered.");
        }

        var purpose = string.IsNullOrWhiteSpace(request.PairingCode) ? "connect" : "pair";
        if (!TryConsumeChallenge(request.ChallengeId, controllerDevice.DeviceId, purpose, now, out var challenge, out var challengeError))
        {
            _store.AppendAuditEvent("AccessChallengeFailed", controllerDevice.DeviceId, null, false, challengeError, now);
            return new ServiceResult<ControllerRequestStatusDto>(false, 401, challengeError);
        }

        var payload = AuthCryptoHelper.BuildChallengePayload(
            challenge!.ChallengeId,
            challenge.NonceBase64,
            challenge.Purpose,
            controllerDevice.DeviceId,
            challenge.IssuedAtUtc);

        if (!AuthCryptoHelper.TryVerifySignature(
                controllerDevice.PublicKeySpkiBase64,
                controllerDevice.PublicKeyThumbprint,
                payload,
                request.SignatureBase64,
                out _,
                out var sigError))
        {
            var err = $"Authentication failed: {sigError}";
            _store.AppendAuditEvent("AccessSignatureFailed", controllerDevice.DeviceId, null, false, err, now);
            return new ServiceResult<ControllerRequestStatusDto>(false, 401, err);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) || !session.IsOpen)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 404, $"Host session {normalizedSession} is not active or offline.");
        }

        if (string.Equals(controllerDevice.DeviceId, session.HostDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 400, "A device cannot initiate a remote session to itself.");
        }

        var hostDevice = _store.GetRegisteredDevice(session.HostDeviceId);
        if (hostDevice is null)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 404, "Host device registration is unavailable.");
        }

        // Enforce persisted revocation on the server across sessions and server restarts.
        var existingAuth = _store.GetAuthorization(hostDevice.DeviceId, controllerDevice.DeviceId);
        if (existingAuth?.TrustState == DeviceTrustState.Revoked)
        {
            const string revokedMsg = "Authorization for this device has been revoked by the Host.";
            _store.AppendAuditEvent("RevokedAccessBlocked", controllerDevice.DeviceId, hostDevice.DeviceId, false, revokedMsg, now);
            return new ServiceResult<ControllerRequestStatusDto>(false, 403, revokedMsg);
        }

        var pairingVerified = false;
        if (!string.IsNullOrWhiteSpace(request.PairingCode))
        {
            var tokenResult = session.VerifyAndConsumePairingCode(request.PairingCode, now);
            if (!tokenResult.IsValid)
            {
                _store.AppendAuditEvent("PairingRejected", controllerDevice.DeviceId, hostDevice.DeviceId, false, tokenResult.Message, now);
                return new ServiceResult<ControllerRequestStatusDto>(false, 401, tokenResult.Message);
            }

            pairingVerified = true;
        }

        var reqId = Guid.NewGuid().ToString("N");
        var isTrusted = existingAuth?.TrustState == DeviceTrustState.Trusted;
        var entry = new SessionAccessEntry(
            reqId,
            normalizedSession,
            controllerDevice.DeviceId,
            controllerDevice.DisplayName,
            controllerDevice.Platform,
            controllerDevice.PublicKeyThumbprint,
            pairingVerified,
            isTrusted,
            request.RequestRemoteControl,
            now);

        session.AddOrUpdateRequest(entry);

        // Fresh explicit Host approval is always required for every new session.
        var dto = entry.ToStatusDto(hostDevice);
        return new ServiceResult<ControllerRequestStatusDto>(true, 200, dto.Message, dto);
    }

    public ServiceResult<IReadOnlyList<PendingHostApprovalDto>> GetPendingRequests(
        string sessionId,
        string hostDeviceId,
        DateTimeOffset timestampUtc,
        string signatureBase64,
        DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(sessionId);
        if (!VerifyDeviceCommand(hostDeviceId, "poll-requests", normalizedSession, timestampUtc, signatureBase64, now, out _, out var error))
        {
            return new ServiceResult<IReadOnlyList<PendingHostApprovalDto>>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) ||
            !string.Equals(session.HostDeviceId, hostDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<IReadOnlyList<PendingHostApprovalDto>>(false, 404, "Host session not found.");
        }

        return new ServiceResult<IReadOnlyList<PendingHostApprovalDto>>(true, 200, "OK", session.GetPendingApprovals());
    }

    public ServiceResult<ControllerRequestStatusDto> RespondToRequest(HostApprovalDecisionRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(request.SessionId);
        var action = $"respond:{request.RequestId}:{request.Approve}";
        if (!VerifyDeviceCommand(request.HostDeviceId, action, normalizedSession, request.TimestampUtc, request.SignatureBase64, now, out var hostDevice, out var error))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) ||
            !string.Equals(session.HostDeviceId, request.HostDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 404, "Host session not found.");
        }

        if (!session.TryGetRequest(request.RequestId, out var entry) || entry is null)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 404, "Pending connection request not found.");
        }

        if (entry.Status != ConnectionStatus.AwaitingApproval)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 409, "Connection request is no longer awaiting approval.");
        }

        var existingAuth = _store.GetAuthorization(hostDevice!.DeviceId, entry.ControllerDeviceId);
        if (request.Approve && existingAuth?.TrustState == DeviceTrustState.Revoked)
        {
            entry.Status = ConnectionStatus.Terminated;
            entry.Permission = RemoteControlPermission.None;
            entry.Message = "Authorization for this device has been revoked by the Host.";
            return new ServiceResult<ControllerRequestStatusDto>(false, 403, entry.Message);
        }

        if (request.Approve)
        {
            entry.Status = ConnectionStatus.Connected;
            entry.Permission = request.AllowRemoteControl ? RemoteControlPermission.Granted : RemoteControlPermission.ViewOnly;
            entry.Message = request.AllowRemoteControl
                ? "Host approved session with remote mouse & keyboard control."
                : "Host approved session in View Only mode.";

            if (request.PersistTrustedDevice)
            {
                _store.UpsertAuthorization(new PersistedDeviceAuthorization(
                    hostDevice.DeviceId,
                    entry.ControllerDeviceId,
                    DeviceTrustState.Trusted,
                    AllowViewScreen: true,
                    AllowRemoteInput: request.AllowRemoteControl,
                    UpdatedAtUtc: now,
                    RevokedAtUtc: null));
            }

            _store.AppendAuditEvent("SessionApproved", hostDevice.DeviceId, entry.ControllerDeviceId, true, entry.Message, now);
        }
        else
        {
            entry.Status = ConnectionStatus.Rejected;
            entry.Permission = RemoteControlPermission.None;
            entry.Message = "Host denied the connection request.";
            _store.AppendAuditEvent("SessionDenied", hostDevice.DeviceId, entry.ControllerDeviceId, true, entry.Message, now);
        }

        var dto = entry.ToStatusDto(hostDevice);
        return new ServiceResult<ControllerRequestStatusDto>(true, 200, dto.Message, dto);
    }

    public ServiceResult<string> RevokeDevice(HostSessionControlRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var sessionScope = SessionIdHelper.IsValid(request.SessionId)
            ? SessionIdHelper.Format(request.SessionId)
            : "global";

        if (!VerifyDeviceCommand(request.HostDeviceId, "revoke-device", sessionScope, request.TimestampUtc, request.SignatureBase64, now, out var hostDevice, out var error))
        {
            return new ServiceResult<string>(false, 401, error);
        }

        if (string.IsNullOrWhiteSpace(request.TargetDeviceId))
        {
            return new ServiceResult<string>(false, 400, "TargetDeviceId is required.");
        }

        var targetDevice = _store.GetRegisteredDevice(request.TargetDeviceId.Trim());
        if (targetDevice is null)
        {
            return new ServiceResult<string>(false, 404, "Target device is not registered.");
        }

        // Persist revocation in SQLite across all session IDs and server restarts.
        _store.UpsertAuthorization(new PersistedDeviceAuthorization(
            hostDevice!.DeviceId,
            targetDevice.DeviceId,
            DeviceTrustState.Revoked,
            AllowViewScreen: false,
            AllowRemoteInput: false,
            UpdatedAtUtc: now,
            RevokedAtUtc: now));

        foreach (var session in _sessions.Values.Where(s =>
                     string.Equals(s.HostDeviceId, hostDevice.DeviceId, StringComparison.OrdinalIgnoreCase)))
        {
            session.RevokeController(targetDevice.DeviceId);
        }

        var message = $"Authorization revoked for device {targetDevice.DeviceId}.";
        _store.AppendAuditEvent("DeviceRevoked", hostDevice.DeviceId, targetDevice.DeviceId, true, message, now);
        return new ServiceResult<string>(true, 200, message);
    }

    public ServiceResult<string> RevokeSessionControl(HostSessionControlRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(request.SessionId);
        if (!VerifyDeviceCommand(request.HostDeviceId, "revoke-control", normalizedSession, request.TimestampUtc, request.SignatureBase64, now, out var hostDevice, out var error))
        {
            return new ServiceResult<string>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) ||
            !string.Equals(session.HostDeviceId, hostDevice!.DeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<string>(false, 404, "Host session not found.");
        }

        session.DowngradeActiveControl();
        _store.AppendAuditEvent("ControlRevoked", hostDevice.DeviceId, null, true, "Remote control revoked to View Only.", now);
        return new ServiceResult<string>(true, 200, "Remote control permission revoked to View Only.");
    }

    public ServiceResult<string> TerminateSession(HostSessionControlRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(request.SessionId);
        if (!VerifyDeviceCommand(request.HostDeviceId, "terminate-session", normalizedSession, request.TimestampUtc, request.SignatureBase64, now, out var hostDevice, out var error))
        {
            return new ServiceResult<string>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) ||
            !string.Equals(session.HostDeviceId, hostDevice!.DeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<string>(false, 404, "Host session not found.");
        }

        session.TerminateAll();
        _store.AppendAuditEvent("SessionTerminated", hostDevice.DeviceId, null, true, $"Session {normalizedSession} terminated by Host.", now);
        return new ServiceResult<string>(true, 200, "Session terminated immediately by the Host.");
    }

    public ServiceResult<ControllerRequestStatusDto> GetRequestStatus(
        string sessionId,
        string requestId,
        string controllerDeviceId,
        DateTimeOffset timestampUtc,
        string signatureBase64,
        DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(sessionId);
        if (!VerifyDeviceCommand(controllerDeviceId, "poll-status", normalizedSession, timestampUtc, signatureBase64, now, out _, out var error))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) ||
            !session.TryGetRequest(requestId, out var entry) ||
            entry is null ||
            !string.Equals(entry.ControllerDeviceId, controllerDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 404, "Session request not found.");
        }

        var hostDevice = _store.GetRegisteredDevice(session.HostDeviceId);
        if (hostDevice is null)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 404, "Host device registration is unavailable.");
        }

        return new ServiceResult<ControllerRequestStatusDto>(true, 200, entry.Message, entry.ToStatusDto(hostDevice));
    }

    public ServiceResult<DevicePresenceDto> RecordHeartbeat(DeviceHeartbeatRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        if (!VerifyDeviceCommand(request.DeviceId, "heartbeat", "presence", request.TimestampUtc, request.SignatureBase64, now, out var device, out var error))
        {
            return new ServiceResult<DevicePresenceDto>(false, 401, error);
        }

        var status = request.InSession ? DeviceOnlineStatus.InSession : DeviceOnlineStatus.Online;
        _heartbeats[device!.DeviceId] = new DeviceHeartbeatState(status, now);
        return new ServiceResult<DevicePresenceDto>(true, 200, "OK", new DevicePresenceDto(device.DeviceId, status, now));
    }

    public ServiceResult<IReadOnlyList<DevicePresenceDto>> QueryDeviceStatuses(DeviceStatusQueryRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        if (!VerifyDeviceCommand(request.RequesterDeviceId, "query-statuses", "presence", request.TimestampUtc, request.SignatureBase64, now, out _, out var error))
        {
            return new ServiceResult<IReadOnlyList<DevicePresenceDto>>(false, 401, error);
        }

        var results = new List<DevicePresenceDto>();
        foreach (var targetId in request.TargetDeviceIds.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (_heartbeats.TryGetValue(targetId, out var hb) && now - hb.LastSeenUtc <= TimeSpan.FromSeconds(15))
            {
                results.Add(new DevicePresenceDto(targetId, hb.Status, hb.LastSeenUtc));
            }
            else
            {
                results.Add(new DevicePresenceDto(targetId, DeviceOnlineStatus.Offline, hb?.LastSeenUtc));
            }
        }

        return new ServiceResult<IReadOnlyList<DevicePresenceDto>>(true, 200, "OK", results);
    }

    public ServiceResult<WebRtcSignalEnvelope> RelaySignal(WebRtcSignalRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(request.SessionId);
        var action = $"signal:{request.SignalType}:{request.TargetDeviceId}";
        if (!VerifyDeviceCommand(request.FromDeviceId, action, normalizedSession, request.TimestampUtc, request.SignatureBase64, now, out var sender, out var error))
        {
            return new ServiceResult<WebRtcSignalEnvelope>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) || !session.IsOpen)
        {
            return new ServiceResult<WebRtcSignalEnvelope>(false, 404, "Active Host session not found.");
        }

        if (!session.IsAuthorizedParticipant(sender!.DeviceId) || !session.IsAuthorizedParticipant(request.TargetDeviceId))
        {
            return new ServiceResult<WebRtcSignalEnvelope>(false, 403, "WebRTC signalling is permitted only between explicitly approved session peers.");
        }

        var controllerId = string.Equals(session.HostDeviceId, sender.DeviceId, StringComparison.OrdinalIgnoreCase)
            ? request.TargetDeviceId
            : sender.DeviceId;
        var auth = _store.GetAuthorization(session.HostDeviceId, controllerId);
        if (auth?.TrustState == DeviceTrustState.Revoked)
        {
            return new ServiceResult<WebRtcSignalEnvelope>(false, 403, "Authorization for this device has been revoked by the Host.");
        }

        var seq = Interlocked.Increment(ref _signalSequence);
        var envelope = new WebRtcSignalEnvelope(
            seq,
            normalizedSession,
            sender.DeviceId,
            request.TargetDeviceId,
            request.SignalType,
            request.Payload,
            now);

        session.EnqueueSignal(envelope);
        return new ServiceResult<WebRtcSignalEnvelope>(true, 200, "Relayed", envelope);
    }

    public ServiceResult<IReadOnlyList<WebRtcSignalEnvelope>> PollSignals(
        string sessionId,
        string deviceId,
        long afterSequenceId,
        DateTimeOffset timestampUtc,
        string signatureBase64,
        DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(sessionId);
        if (!VerifyDeviceCommand(deviceId, "poll-signals", normalizedSession, timestampUtc, signatureBase64, now, out var device, out var error))
        {
            return new ServiceResult<IReadOnlyList<WebRtcSignalEnvelope>>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) || !session.IsOpen)
        {
            return new ServiceResult<IReadOnlyList<WebRtcSignalEnvelope>>(false, 404, "Active Host session not found.");
        }

        if (!session.IsAuthorizedParticipant(device!.DeviceId))
        {
            return new ServiceResult<IReadOnlyList<WebRtcSignalEnvelope>>(false, 403, "Device is not an authorized participant of this session.");
        }

        var signals = session.ReadSignalsFor(device.DeviceId, afterSequenceId);
        return new ServiceResult<IReadOnlyList<WebRtcSignalEnvelope>>(true, 200, "OK", signals);
    }

    public ServiceResult<ControllerRequestStatusDto> RequestOrReleaseControl(ControllerControlPermissionRequest request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(request.SessionId);
        var action = $"control-perm:{request.RequestControl}";
        if (!VerifyDeviceCommand(request.ControllerDeviceId, action, normalizedSession, request.TimestampUtc, request.SignatureBase64, now, out var controller, out var error))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) || !session.IsOpen)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 404, "Active Host session not found.");
        }

        var auth = _store.GetAuthorization(session.HostDeviceId, controller!.DeviceId);
        if (auth?.TrustState == DeviceTrustState.Revoked)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 403, "Authorization for this device has been revoked by the Host.");
        }

        var entry = session.GetConnectedEntry(controller.DeviceId);
        if (entry is null)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 403, "Controller does not have an approved active session.");
        }

        if (request.RequestControl)
        {
            entry.Permission = RemoteControlPermission.Requested;
            entry.ControlRequestedAtUtc = now;
            entry.Message = "Simulated remote assistance requested — awaiting explicit Host approval.";
            _store.AppendAuditEvent("ControlRequested", controller.DeviceId, session.HostDeviceId, true, entry.Message, now);
        }
        else
        {
            entry.Permission = RemoteControlPermission.ViewOnly;
            entry.ControlRequestedAtUtc = null;
            entry.Message = "Controller released simulated remote assistance (View Only).";
            _store.AppendAuditEvent("ControlReleased", controller.DeviceId, session.HostDeviceId, true, entry.Message, now);
        }

        var hostDevice = _store.GetRegisteredDevice(session.HostDeviceId)!;
        return new ServiceResult<ControllerRequestStatusDto>(true, 200, entry.Message, entry.ToStatusDto(hostDevice));
    }

    public ServiceResult<PendingControlPermissionDto?> GetPendingControlRequest(
        string sessionId,
        string hostDeviceId,
        DateTimeOffset timestampUtc,
        string signatureBase64,
        DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(sessionId);
        if (!VerifyDeviceCommand(hostDeviceId, "poll-control", normalizedSession, timestampUtc, signatureBase64, now, out _, out var error))
        {
            return new ServiceResult<PendingControlPermissionDto?>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) ||
            !string.Equals(session.HostDeviceId, hostDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<PendingControlPermissionDto?>(false, 404, "Host session not found.");
        }

        return new ServiceResult<PendingControlPermissionDto?>(true, 200, "OK", session.GetPendingControlRequest());
    }

    public ServiceResult<ControllerRequestStatusDto> DecideControlPermission(HostControlPermissionDecision request, DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var normalizedSession = SessionIdHelper.Format(request.SessionId);
        var action = $"decide-control:{request.ControllerDeviceId}:{request.GrantControl}";
        if (!VerifyDeviceCommand(request.HostDeviceId, action, normalizedSession, request.TimestampUtc, request.SignatureBase64, now, out var hostDevice, out var error))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 401, error);
        }

        if (!_sessions.TryGetValue(normalizedSession, out var session) ||
            !string.Equals(session.HostDeviceId, hostDevice!.DeviceId, StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 404, "Host session not found.");
        }

        var entry = session.GetConnectedEntry(request.ControllerDeviceId);
        if (entry is null)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 404, "Active Controller session not found.");
        }

        var auth = _store.GetAuthorization(hostDevice.DeviceId, entry.ControllerDeviceId);
        if (request.GrantControl && auth?.TrustState == DeviceTrustState.Revoked)
        {
            return new ServiceResult<ControllerRequestStatusDto>(false, 403, "Authorization for this device has been revoked by the Host.");
        }

        entry.ControlRequestedAtUtc = null;
        if (request.GrantControl)
        {
            entry.Permission = RemoteControlPermission.Granted;
            entry.Message = "Host granted simulated remote assistance (isolated sandbox — no OS input).";
            _store.AppendAuditEvent("SimulatedControlGranted", hostDevice.DeviceId, entry.ControllerDeviceId, true, entry.Message, now);
        }
        else
        {
            entry.Permission = RemoteControlPermission.Revoked;
            entry.Message = "Host withdrew/denied simulated remote assistance (View Only).";
            _store.AppendAuditEvent("SimulatedControlWithdrawn", hostDevice.DeviceId, entry.ControllerDeviceId, true, entry.Message, now);
        }

        return new ServiceResult<ControllerRequestStatusDto>(true, 200, entry.Message, entry.ToStatusDto(hostDevice));
    }

    private bool VerifyDeviceCommand(
        string deviceId,
        string action,
        string sessionId,
        DateTimeOffset timestampUtc,
        string signatureBase64,
        DateTimeOffset now,
        out PersistedRegisteredDevice? device,
        out string error)
    {
        device = _store.GetRegisteredDevice(deviceId);
        if (device is null)
        {
            error = "Device is not registered.";
            return false;
        }

        if ((now - timestampUtc).Duration() > CommandTimestampWindow)
        {
            error = "Signed command timestamp is outside the allowed clock skew window.";
            return false;
        }

        var payload = AuthCryptoHelper.BuildSessionCommandPayload(action, sessionId, device.DeviceId, timestampUtc);
        return AuthCryptoHelper.TryVerifySignature(
            device.PublicKeySpkiBase64,
            device.PublicKeyThumbprint,
            payload,
            signatureBase64,
            out _,
            out error);
    }

    private bool TryConsumeChallenge(
        string challengeId,
        string deviceId,
        string expectedPurpose,
        DateTimeOffset now,
        out AuthChallengeState? challenge,
        out string error)
    {
        if (string.IsNullOrWhiteSpace(challengeId) || !_challenges.TryRemove(challengeId, out challenge))
        {
            challenge = null;
            error = "Authentication challenge is invalid or has already been consumed.";
            return false;
        }

        if (!string.Equals(challenge.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(challenge.Purpose, expectedPurpose, StringComparison.Ordinal))
        {
            error = "Authentication challenge context mismatch.";
            return false;
        }

        if (now >= challenge.ExpiresAtUtc)
        {
            error = "Authentication challenge has expired.";
            return false;
        }

        error = string.Empty;
        return true;
    }

    private void PruneExpiredChallenges(DateTimeOffset now)
    {
        foreach (var pair in _challenges)
        {
            if (now >= pair.Value.ExpiresAtUtc)
            {
                _challenges.TryRemove(pair.Key, out _);
            }
        }
    }

    private bool TryConsumeRateLimit(string bucketKey, int maxPerMinute, DateTimeOffset now)
    {
        var queue = _rateBuckets.GetOrAdd(bucketKey, _ => new Queue<DateTimeOffset>());
        lock (queue)
        {
            var cutoff = now.AddMinutes(-1);
            while (queue.Count > 0 && queue.Peek() < cutoff)
            {
                queue.Dequeue();
            }

            if (queue.Count >= maxPerMinute)
            {
                return false;
            }

            queue.Enqueue(now);
            return true;
        }
    }

    private sealed record DeviceHeartbeatState(
        DeviceOnlineStatus Status,
        DateTimeOffset LastSeenUtc);

    private sealed record AuthChallengeState(
        string ChallengeId,
        string NonceBase64,
        string Purpose,
        string DeviceId,
        DateTimeOffset IssuedAtUtc,
        DateTimeOffset ExpiresAtUtc);

    private sealed class HostSessionState
    {
        private readonly object _sync = new();
        private readonly Dictionary<string, SessionAccessEntry> _requests = new(StringComparer.Ordinal);
        private readonly List<WebRtcSignalEnvelope> _signals = [];
        private SingleUsePairingToken? _pairingToken;

        public HostSessionState(string sessionId, string hostDeviceId, DateTimeOffset openedAtUtc)
        {
            SessionId = sessionId;
            HostDeviceId = hostDeviceId;
            OpenedAtUtc = openedAtUtc;
            IsOpen = true;
        }

        public string SessionId { get; }
        public string HostDeviceId { get; }
        public DateTimeOffset OpenedAtUtc { get; }
        public bool IsOpen { get; set; }

        public void SetPairingToken(SingleUsePairingToken token)
        {
            lock (_sync)
            {
                _pairingToken = token;
            }
        }

        public void CancelPairingToken()
        {
            lock (_sync)
            {
                _pairingToken?.Cancel();
            }
        }

        public PairingValidationResult VerifyAndConsumePairingCode(string candidateCode, DateTimeOffset now)
        {
            lock (_sync)
            {
                if (_pairingToken is null)
                {
                    return new PairingValidationResult(false, PairingCodeStatus.NotGenerated, "Host has not generated an active pairing code.");
                }

                return _pairingToken.TryVerifyAndConsume(candidateCode, now);
            }
        }

        public void RevokeController(string controllerDeviceId)
        {
            lock (_sync)
            {
                foreach (var req in _requests.Values.Where(r =>
                             string.Equals(r.ControllerDeviceId, controllerDeviceId, StringComparison.OrdinalIgnoreCase) &&
                             r.Status is ConnectionStatus.AwaitingApproval or ConnectionStatus.Connected))
                {
                    req.Status = ConnectionStatus.Terminated;
                    req.Permission = RemoteControlPermission.None;
                    req.Message = "Authorization for this device was revoked by the Host.";
                }
            }
        }

        public void AddOrUpdateRequest(SessionAccessEntry entry)
        {
            lock (_sync)
            {
                _requests[entry.RequestId] = entry;
            }
        }

        public bool TryGetRequest(string requestId, out SessionAccessEntry? entry)
        {
            lock (_sync)
            {
                return _requests.TryGetValue(requestId, out entry);
            }
        }

        public IReadOnlyList<PendingHostApprovalDto> GetPendingApprovals()
        {
            lock (_sync)
            {
                return _requests.Values
                    .Where(r => r.Status == ConnectionStatus.AwaitingApproval)
                    .Select(r => new PendingHostApprovalDto(
                        r.RequestId,
                        r.SessionId,
                        r.ControllerDeviceId,
                        r.ControllerDeviceName,
                        r.ControllerPlatform,
                        r.ControllerThumbprint,
                        r.PairingCodeVerified,
                        r.IsTrustedDevice,
                        r.RequestedRemoteControl,
                        r.RequestedAtUtc))
                    .ToList();
            }
        }

        public void DowngradeActiveControl()
        {
            lock (_sync)
            {
                foreach (var req in _requests.Values.Where(r => r.Status == ConnectionStatus.Connected))
                {
                    req.Permission = RemoteControlPermission.Revoked;
                    req.Message = "Remote control permission revoked by the Host (View Only).";
                }
            }
        }

        public void TerminateAll()
        {
            lock (_sync)
            {
                IsOpen = false;
                _signals.Clear();
                foreach (var req in _requests.Values.Where(r => r.Status is ConnectionStatus.AwaitingApproval or ConnectionStatus.Connected))
                {
                    req.Status = ConnectionStatus.Terminated;
                    req.Permission = RemoteControlPermission.None;
                    req.Message = "Session terminated immediately by the Host.";
                }
            }
        }

        public SessionAccessEntry? GetConnectedEntry(string controllerDeviceId)
        {
            lock (_sync)
            {
                return _requests.Values.FirstOrDefault(r =>
                    string.Equals(r.ControllerDeviceId, controllerDeviceId, StringComparison.OrdinalIgnoreCase) &&
                    r.Status == ConnectionStatus.Connected);
            }
        }

        public PendingControlPermissionDto? GetPendingControlRequest()
        {
            lock (_sync)
            {
                var pending = _requests.Values.FirstOrDefault(r =>
                    r.Status == ConnectionStatus.Connected &&
                    r.Permission == RemoteControlPermission.Requested);

                return pending is null
                    ? null
                    : new PendingControlPermissionDto(
                        SessionId,
                        pending.ControllerDeviceId,
                        pending.ControllerDeviceName,
                        pending.ControlRequestedAtUtc ?? DateTimeOffset.UtcNow);
            }
        }

        public bool IsAuthorizedParticipant(string deviceId)
        {
            if (string.Equals(HostDeviceId, deviceId, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            lock (_sync)
            {
                return _requests.Values.Any(r =>
                    string.Equals(r.ControllerDeviceId, deviceId, StringComparison.OrdinalIgnoreCase) &&
                    r.Status == ConnectionStatus.Connected);
            }
        }

        public void EnqueueSignal(WebRtcSignalEnvelope signal)
        {
            lock (_sync)
            {
                _signals.Add(signal);
                if (_signals.Count > 200)
                {
                    _signals.RemoveRange(0, _signals.Count - 200);
                }
            }
        }

        public IReadOnlyList<WebRtcSignalEnvelope> ReadSignalsFor(string targetDeviceId, long afterSequenceId)
        {
            lock (_sync)
            {
                return _signals
                    .Where(s => s.SequenceId > afterSequenceId &&
                                string.Equals(s.TargetDeviceId, targetDeviceId, StringComparison.OrdinalIgnoreCase))
                    .ToList();
            }
        }
    }

    private sealed class SessionAccessEntry
    {
        public SessionAccessEntry(
            string requestId,
            string sessionId,
            string controllerDeviceId,
            string controllerDeviceName,
            string controllerPlatform,
            string controllerThumbprint,
            bool pairingCodeVerified,
            bool isTrustedDevice,
            bool requestedRemoteControl,
            DateTimeOffset requestedAtUtc)
        {
            RequestId = requestId;
            SessionId = sessionId;
            ControllerDeviceId = controllerDeviceId;
            ControllerDeviceName = controllerDeviceName;
            ControllerPlatform = controllerPlatform;
            ControllerThumbprint = controllerThumbprint;
            PairingCodeVerified = pairingCodeVerified;
            IsTrustedDevice = isTrustedDevice;
            RequestedRemoteControl = requestedRemoteControl;
            RequestedAtUtc = requestedAtUtc;
            Status = ConnectionStatus.AwaitingApproval;
            Permission = RemoteControlPermission.None;
            Message = pairingCodeVerified
                ? "Pairing code verified. Awaiting explicit Host approval."
                : "Authenticated request sent. Awaiting explicit Host approval.";
        }

        public string RequestId { get; }
        public string SessionId { get; }
        public string ControllerDeviceId { get; }
        public string ControllerDeviceName { get; }
        public string ControllerPlatform { get; }
        public string ControllerThumbprint { get; }
        public bool PairingCodeVerified { get; }
        public bool IsTrustedDevice { get; }
        public bool RequestedRemoteControl { get; }
        public DateTimeOffset RequestedAtUtc { get; }
        public ConnectionStatus Status { get; set; }
        public RemoteControlPermission Permission { get; set; }
        public DateTimeOffset? ControlRequestedAtUtc { get; set; }
        public string Message { get; set; }

        public ControllerRequestStatusDto ToStatusDto(PersistedRegisteredDevice hostDevice) =>
            new(
                RequestId,
                SessionId,
                Status,
                Permission,
                hostDevice.DeviceId,
                hostDevice.DisplayName,
                hostDevice.PublicKeyThumbprint,
                PairingCodeVerified,
                Message);
    }
}
