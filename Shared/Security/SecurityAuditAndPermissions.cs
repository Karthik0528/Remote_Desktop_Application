using System.Text.Json;
using Shared.Enums;

namespace Shared.Security;

/// <summary>
/// Structured security audit event persisted for compliance and troubleshooting.
/// </summary>
public sealed record SecurityAuditEvent(
    string EventId,
    DateTimeOffset TimestampUtc,
    string EventType,
    string Severity,
    string ActorDeviceId,
    string? TargetDeviceId,
    bool Success,
    string Summary)
{
    public string FormattedLocalTime => TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
}

/// <summary>
/// Persists and queries security audit logs.
/// </summary>
public interface ISecurityAuditStore
{
    Task RecordAsync(SecurityAuditEvent auditEvent, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<SecurityAuditEvent>> GetEventsAsync(CancellationToken cancellationToken = default);
}

public sealed class LocalSecurityAuditStore : ISecurityAuditStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _auditFilePath;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public LocalSecurityAuditStore(string? storageRoot = null, string fileName = "security-audit.json")
    {
        var root = storageRoot ?? LocalDeviceIdentityStore.GetDefaultStorageRoot();
        _auditFilePath = Path.Combine(root, fileName);
    }

    public async Task RecordAsync(SecurityAuditEvent auditEvent, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var events = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            events.Insert(0, auditEvent);
            if (events.Count > 500)
            {
                events.RemoveRange(500, events.Count - 500);
            }

            var dir = Path.GetDirectoryName(_auditFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = JsonSerializer.Serialize(events, JsonOptions);
            await File.WriteAllTextAsync(_auditFilePath, json, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<SecurityAuditEvent>> GetEventsAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<List<SecurityAuditEvent>> LoadInternalAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(_auditFilePath))
        {
            return [];
        }

        var json = await File.ReadAllTextAsync(_auditFilePath, cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Deserialize<List<SecurityAuditEvent>>(json, JsonOptions) ?? [];
    }
}

/// <summary>
/// Enforces Host-controlled session permission state transitions and immediate revocation/termination.
/// </summary>
public sealed class SessionPermissionManager
{
    public string? ActiveSessionId { get; private set; }
    public string? PeerDeviceId { get; private set; }
    public RemoteControlPermission ActivePermission { get; private set; } = RemoteControlPermission.None;
    public bool IsSessionActive => ActiveSessionId is not null && ActivePermission != RemoteControlPermission.None;

    public void BeginAuthorizedSession(string sessionId, string peerDeviceId, bool grantRemoteControl)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);

        ActiveSessionId = sessionId;
        PeerDeviceId = peerDeviceId;
        ActivePermission = grantRemoteControl ? RemoteControlPermission.Granted : RemoteControlPermission.ViewOnly;
    }

    public bool GrantRemoteControl()
    {
        if (!IsSessionActive)
        {
            return false;
        }

        ActivePermission = RemoteControlPermission.Granted;
        return true;
    }

    public bool RevokeRemoteControl()
    {
        if (!IsSessionActive)
        {
            return false;
        }

        ActivePermission = RemoteControlPermission.Revoked;
        return true;
    }

    public void EndSession()
    {
        ActiveSessionId = null;
        PeerDeviceId = null;
        ActivePermission = RemoteControlPermission.None;
    }
}
