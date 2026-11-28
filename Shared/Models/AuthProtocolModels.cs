using Shared.Enums;

namespace Shared.Models;

/// <summary>
/// Request for a single-use cryptographic authentication challenge.
/// </summary>
public sealed record AuthChallengeRequest(
    string DeviceId,
    string Purpose);

/// <summary>
/// Server-issued single-use nonce challenge for registration, pairing, or session requests.
/// </summary>
public sealed record AuthChallengeResponse(
    string ChallengeId,
    string NonceBase64,
    string Purpose,
    string DeviceId,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc);

/// <summary>
/// Signed device registration payload sent to Signalling.
/// </summary>
public sealed record DeviceRegistrationRequest(
    string DeviceId,
    string DisplayName,
    string Platform,
    string PublicKeySpkiBase64,
    string ChallengeId,
    string SignatureBase64);

/// <summary>
/// Server-verified device registration receipt.
/// </summary>
public sealed record DeviceRegistrationResult(
    bool IsSuccess,
    string DeviceId,
    string PublicKeyThumbprint,
    DateTimeOffset RegisteredAtUtc,
    string Message);

/// <summary>
/// Signed request by Host to publish an active session and optional single-use pairing code.
/// </summary>
public sealed record OpenHostSessionRequest(
    string SessionId,
    string HostDeviceId,
    string? PairingCode,
    DateTimeOffset? PairingExpiresAtUtc,
    DateTimeOffset TimestampUtc,
    string SignatureBase64);

/// <summary>
/// Signed request by Host to publish or cancel a single-use pairing code.
/// </summary>
public sealed record PublishPairingCodeRequest(
    string SessionId,
    string HostDeviceId,
    string? PairingCode,
    DateTimeOffset? ExpiresAtUtc,
    DateTimeOffset TimestampUtc,
    string SignatureBase64);

/// <summary>
/// Signed request by Controller to pair with a Host using an expiring single-use pairing code or request session access.
/// </summary>
public sealed record ControllerAccessRequest(
    string SessionId,
    string ControllerDeviceId,
    string ChallengeId,
    string SignatureBase64,
    string? PairingCode,
    bool RequestRemoteControl);

/// <summary>
/// Pending consent request delivered to the Host from Signalling.
/// </summary>
public sealed record PendingHostApprovalDto(
    string RequestId,
    string SessionId,
    string ControllerDeviceId,
    string ControllerDeviceName,
    string ControllerPlatform,
    string ControllerThumbprint,
    bool PairingCodeVerified,
    bool IsTrustedDevice,
    bool RequestedRemoteControl,
    DateTimeOffset RequestedAtUtc);

/// <summary>
/// Signed Host response approving or denying a Controller connection/pairing request.
/// </summary>
public sealed record HostApprovalDecisionRequest(
    string SessionId,
    string HostDeviceId,
    string RequestId,
    bool Approve,
    bool AllowRemoteControl,
    bool PersistTrustedDevice,
    DateTimeOffset TimestampUtc,
    string SignatureBase64);

/// <summary>
/// Signed Host command to update active session permissions, revoke a device, or terminate a session.
/// </summary>
public sealed record HostSessionControlRequest(
    string SessionId,
    string HostDeviceId,
    string? TargetDeviceId,
    DateTimeOffset TimestampUtc,
    string SignatureBase64);

/// <summary>
/// Status returned to Controller polling for Host approval and active permission state.
/// </summary>
public sealed record ControllerRequestStatusDto(
    string RequestId,
    string SessionId,
    ConnectionStatus Status,
    RemoteControlPermission Permission,
    string HostDeviceId,
    string HostDeviceName,
    string HostThumbprint,
    bool PairingVerified,
    string Message);

/// <summary>
/// Signed device heartbeat updating online presence on Signalling.
/// </summary>
public sealed record DeviceHeartbeatRequest(
    string DeviceId,
    bool InSession,
    DateTimeOffset TimestampUtc,
    string SignatureBase64);

/// <summary>
/// Signed query for online/offline status of paired devices.
/// </summary>
public sealed record DeviceStatusQueryRequest(
    string RequesterDeviceId,
    List<string> TargetDeviceIds,
    DateTimeOffset TimestampUtc,
    string SignatureBase64);

public sealed record DevicePresenceDto(
    string DeviceId,
    DeviceOnlineStatus OnlineStatus,
    DateTimeOffset? LastSeenAtUtc);

/// <summary>
/// Signed WebRTC SDP offer/answer or ICE candidate relay message routed through Signalling.
/// </summary>
public sealed record WebRtcSignalRequest(
    string SessionId,
    string FromDeviceId,
    string TargetDeviceId,
    string SignalType,
    string Payload,
    DateTimeOffset TimestampUtc,
    string SignatureBase64);

public sealed record WebRtcSignalEnvelope(
    long SequenceId,
    string SessionId,
    string FromDeviceId,
    string TargetDeviceId,
    string SignalType,
    string Payload,
    DateTimeOffset TimestampUtc);

public sealed record ServerHealthStatus(
    bool IsAvailable,
    int? LatencyMs,
    string Message,
    bool IsHttps);

/// <summary>
/// Signed request from an authorized Controller to request or release simulated remote assistance permission.
/// </summary>
public sealed record ControllerControlPermissionRequest(
    string SessionId,
    string ControllerDeviceId,
    bool RequestControl,
    DateTimeOffset TimestampUtc,
    string SignatureBase64);

/// <summary>
/// Signed decision by the Host to grant or withdraw simulated remote assistance permission.
/// </summary>
public sealed record HostControlPermissionDecision(
    string SessionId,
    string HostDeviceId,
    string ControllerDeviceId,
    bool GrantControl,
    DateTimeOffset TimestampUtc,
    string SignatureBase64);

/// <summary>
/// Pending simulated remote assistance request surfaced to the Host for explicit approval.
/// </summary>
public sealed record PendingControlPermissionDto(
    string SessionId,
    string ControllerDeviceId,
    string ControllerDeviceName,
    DateTimeOffset RequestedAtUtc);
