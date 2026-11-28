using Shared.Models;

namespace Shared.Services;

/// <summary>
/// Persists and retrieves the permanent local device identity without hardcoded secrets.
/// </summary>
public interface IDeviceIdentityStore
{
    Task<DeviceIdentity> GetOrCreateIdentityAsync(CancellationToken cancellationToken = default);
    Task<DeviceIdentity> UpdateDisplayNameAsync(string displayName, CancellationToken cancellationToken = default);
    Task<byte[]> SignPayloadAsync(byte[] payload, CancellationToken cancellationToken = default);
}

/// <summary>
/// Persists, queries, and revokes paired trusted devices.
/// </summary>
public interface ITrustedDeviceStore
{
    Task<IReadOnlyList<TrustedDevice>> GetTrustedDevicesAsync(CancellationToken cancellationToken = default);
    Task SaveTrustedDeviceAsync(TrustedDevice device, CancellationToken cancellationToken = default);
    Task<bool> RenameDeviceAsync(string deviceId, string newDisplayName, CancellationToken cancellationToken = default);
    Task<bool> RevokeDeviceAsync(string deviceId, CancellationToken cancellationToken = default);
    Task<bool> UpdatePermissionsAsync(string deviceId, bool allowViewScreen, bool allowRemoteInput, CancellationToken cancellationToken = default);
    Task<bool> RemoveDeviceAsync(string deviceId, CancellationToken cancellationToken = default);
}

/// <summary>
/// Persists and retrieves local session history entries.
/// </summary>
public interface ISessionHistoryStore
{
    Task<IReadOnlyList<SessionHistoryRecord>> GetHistoryAsync(CancellationToken cancellationToken = default);
    Task AddRecordAsync(SessionHistoryRecord record, CancellationToken cancellationToken = default);
    Task ClearHistoryAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Prepares pairing tokens and initiates device pairing once signalling transport is wired.
/// </summary>
public interface IPairingWorkflowService
{
    bool IsRemotePairingAvailable { get; }

    PairingTokenInfo CreateLocalPairingToken(TimeSpan? lifetime = null);
    bool ValidatePairingCode(string? code);
    Task<SessionActionResult> InitiatePairingAsync(string targetDeviceOrSessionId, string pairingCode, CancellationToken cancellationToken = default);
}

/// <summary>
/// Evaluates local device readiness and reports unconfigured remote transport stages honestly.
/// </summary>
public interface IDiagnosticsService
{
    Task<IReadOnlyList<DiagnosticCheckItem>> RunChecksAsync(CancellationToken cancellationToken = default);
}
