namespace Shared.Enums;

/// <summary>
/// Lifecycle states for Host and Controller session connections.
/// </summary>
public enum ConnectionStatus
{
    Offline,
    Ready,
    Validating,
    Connecting,
    Reconnecting,
    AwaitingApproval,
    Connected,
    Rejected,
    Disconnected,
    Terminated,
    Error
}

/// <summary>
/// Remote mouse and keyboard assistance authorization states.
/// </summary>
public enum RemoteControlPermission
{
    None,
    ViewOnly,
    Requested,
    Granted,
    Revoked
}

/// <summary>
/// Streaming quality presets selectable by the user.
/// </summary>
public enum QualityPreset
{
    LowLatency,
    Balanced,
    HighQuality,
    Custom
}

/// <summary>
/// Active ICE/WebRTC network transport path.
/// </summary>
public enum TransportPath
{
    None,
    DirectP2P,
    StunAssisted,
    TurnRelay
}

/// <summary>
/// Reported reachability state of a paired device.
/// </summary>
public enum DeviceOnlineStatus
{
    Unknown,
    Offline,
    Online,
    Busy,
    InSession
}

/// <summary>
/// Authorization lifecycle state for a paired device.
/// </summary>
public enum DeviceTrustState
{
    PendingVerification,
    Trusted,
    Revoked,
    Expired
}

/// <summary>
/// Lifecycle state of a one-time pairing code.
/// </summary>
public enum PairingCodeStatus
{
    NotGenerated,
    Active,
    Used,
    Expired,
    Cancelled
}

/// <summary>
/// Outcome recorded in session history logs.
/// </summary>
public enum SessionOutcome
{
    Completed,
    TerminatedByHost,
    Rejected,
    Failed,
    TransportUnavailable
}

/// <summary>
/// Status of a local or readiness diagnostic check.
/// </summary>
public enum DiagnosticCheckStatus
{
    Pending,
    Passed,
    Warning,
    NotConfigured
}
