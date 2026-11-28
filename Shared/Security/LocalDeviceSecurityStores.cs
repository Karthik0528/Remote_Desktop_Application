using System.Security.Cryptography;
using System.Text.Json;
using Shared.Enums;
using Shared.Models;
using Shared.Services;

namespace Shared.Security;

/// <summary>
/// File-backed store for permanent public device identity metadata.
/// Private key protection via Windows DPAPI is scheduled for Phase 3.
/// </summary>
public sealed class LocalDeviceIdentityStore : IDeviceIdentityStore
{
    private const string KeyPurpose = "DeviceIdentity.ECDSA.P256";
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _identityFilePath;
    private readonly string _protectedKeyFilePath;
    private readonly ISecretProtector _secretProtector;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public LocalDeviceIdentityStore(string? storageRoot = null, ISecretProtector? secretProtector = null)
    {
        var root = storageRoot ?? GetDefaultStorageRoot();
        _identityFilePath = Path.Combine(root, "device-identity.json");
        _protectedKeyFilePath = Path.Combine(root, "device-identity.key.dpapi");
        _secretProtector = secretProtector ?? new WindowsDpapiSecretProtector();
    }

    public async Task<DeviceIdentity> GetOrCreateIdentityAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (TryLoadValidatedExistingIdentity(out var existing))
            {
                return existing!;
            }

            var created = CreateAndProtectNewIdentity();
            await SaveMetadataInternalAsync(created, cancellationToken).ConfigureAwait(false);
            return created;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<DeviceIdentity> UpdateDisplayNameAsync(string displayName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);
        var current = await GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
        var updated = current with { DisplayName = displayName.Trim() };

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await SaveMetadataInternalAsync(updated, cancellationToken).ConfigureAwait(false);
            return updated;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<byte[]> SignPayloadAsync(byte[] payload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var identity = await GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var protectedBytes = await File.ReadAllBytesAsync(_protectedKeyFilePath, cancellationToken).ConfigureAwait(false);
            var pkcs8Bytes = _secretProtector.Unprotect(protectedBytes, KeyPurpose);
            try
            {
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(pkcs8Bytes, out _);

                var currentThumbprint = AuthCryptoHelper.ComputeSpkiThumbprint(ecdsa.ExportSubjectPublicKeyInfo());
                if (!string.Equals(currentThumbprint, identity.PublicKeyThumbprint, StringComparison.OrdinalIgnoreCase))
                {
                    throw new CryptographicException("Protected private key does not match the persisted device identity thumbprint.");
                }

                return ecdsa.SignData(payload, HashAlgorithmName.SHA256);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8Bytes);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private bool TryLoadValidatedExistingIdentity(out DeviceIdentity? identity)
    {
        identity = null;
        if (!File.Exists(_identityFilePath))
        {
            return false;
        }

        var json = File.ReadAllText(_identityFilePath);
        var parsed = JsonSerializer.Deserialize<DeviceIdentity>(json, JsonOptions);
        if (parsed is null || string.IsNullOrWhiteSpace(parsed.DeviceId))
        {
            return false;
        }

        // Cleanly upgrade legacy pre-DPAPI metadata files that have no protected private key yet.
        if (string.IsNullOrWhiteSpace(parsed.PublicKeySpkiBase64) && !File.Exists(_protectedKeyFilePath))
        {
            return false;
        }

        if (!File.Exists(_protectedKeyFilePath) || string.IsNullOrWhiteSpace(parsed.PublicKeySpkiBase64))
        {
            throw new CryptographicException("Device identity metadata and DPAPI private key are inconsistent.");
        }

        var spkiBytes = Convert.FromBase64String(parsed.PublicKeySpkiBase64);
        var computedThumbprint = AuthCryptoHelper.ComputeSpkiThumbprint(spkiBytes);
        if (!string.Equals(computedThumbprint, parsed.PublicKeyThumbprint, StringComparison.OrdinalIgnoreCase))
        {
            throw new CryptographicException("Device identity public key thumbprint failed integrity verification.");
        }

        var protectedKey = File.ReadAllBytes(_protectedKeyFilePath);
        var pkcs8Bytes = _secretProtector.Unprotect(protectedKey, KeyPurpose);
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey(pkcs8Bytes, out _);
            var keyThumbprint = AuthCryptoHelper.ComputeSpkiThumbprint(ecdsa.ExportSubjectPublicKeyInfo());
            if (!string.Equals(keyThumbprint, parsed.PublicKeyThumbprint, StringComparison.OrdinalIgnoreCase))
            {
                throw new CryptographicException("DPAPI-protected private key does not match the device public key.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8Bytes);
        }

        identity = parsed;
        return true;
    }

    private async Task SaveMetadataInternalAsync(DeviceIdentity identity, CancellationToken cancellationToken)
    {
        var dir = Path.GetDirectoryName(_identityFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(identity, JsonOptions);
        await File.WriteAllTextAsync(_identityFilePath, json, cancellationToken).ConfigureAwait(false);
    }

    private DeviceIdentity CreateAndProtectNewIdentity()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spkiBytes = ecdsa.ExportSubjectPublicKeyInfo();
        var pkcs8Bytes = ecdsa.ExportPkcs8PrivateKey();
        try
        {
            var protectedKey = _secretProtector.Protect(pkcs8Bytes, KeyPurpose);
            var dir = Path.GetDirectoryName(_protectedKeyFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllBytes(_protectedKeyFilePath, protectedKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8Bytes);
        }

        return new DeviceIdentity(
            DeviceId: Guid.NewGuid().ToString("D"),
            DisplayName: Environment.MachineName,
            Platform: $"Windows {Environment.OSVersion.Version}",
            PublicKeyThumbprint: AuthCryptoHelper.ComputeSpkiThumbprint(spkiBytes),
            CreatedAtUtc: DateTimeOffset.UtcNow,
            PublicKeySpkiBase64: Convert.ToBase64String(spkiBytes));
    }

    internal static string GetDefaultStorageRoot() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "RemoteDesktop");
}

/// <summary>
/// JSON-persisted store for paired trusted devices and revocable permissions.
/// </summary>
public sealed class LocalTrustedDeviceStore : ITrustedDeviceStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _devicesFilePath;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public LocalTrustedDeviceStore(string? storageRoot = null, string fileName = "trusted-devices.json")
    {
        var root = storageRoot ?? LocalDeviceIdentityStore.GetDefaultStorageRoot();
        _devicesFilePath = Path.Combine(root, fileName);
    }

    public async Task<IReadOnlyList<TrustedDevice>> GetTrustedDevicesAsync(CancellationToken cancellationToken = default)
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

    public async Task SaveTrustedDeviceAsync(TrustedDevice device, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var devices = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            var index = devices.FindIndex(d => string.Equals(d.DeviceId, device.DeviceId, StringComparison.OrdinalIgnoreCase));
            if (index >= 0)
            {
                devices[index] = device;
            }
            else
            {
                devices.Insert(0, device);
            }

            await SaveInternalAsync(devices, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> RevokeDeviceAsync(string deviceId, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var devices = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            var index = devices.FindIndex(d => string.Equals(d.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase));
            if (index < 0)
            {
                return false;
            }

            devices[index] = devices[index] with
            {
                TrustState = DeviceTrustState.Revoked,
                AllowViewScreen = false,
                AllowRemoteInput = false,
                RevokedAtUtc = DateTimeOffset.UtcNow
            };

            await SaveInternalAsync(devices, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> RenameDeviceAsync(string deviceId, string newDisplayName, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(newDisplayName))
        {
            return false;
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var devices = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            var index = devices.FindIndex(d => string.Equals(d.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase));
            if (index < 0)
            {
                return false;
            }

            devices[index] = devices[index] with { DeviceName = newDisplayName.Trim() };
            await SaveInternalAsync(devices, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> UpdatePermissionsAsync(string deviceId, bool allowViewScreen, bool allowRemoteInput, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var devices = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            var index = devices.FindIndex(d => string.Equals(d.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase));
            if (index < 0)
            {
                return false;
            }

            var current = devices[index];
            if (current.TrustState != DeviceTrustState.Trusted)
            {
                return false;
            }

            devices[index] = current with
            {
                AllowViewScreen = allowViewScreen,
                AllowRemoteInput = allowViewScreen && allowRemoteInput
            };

            await SaveInternalAsync(devices, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> RemoveDeviceAsync(string deviceId, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var devices = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            var removed = devices.RemoveAll(d => string.Equals(d.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase)) > 0;
            if (removed)
            {
                await SaveInternalAsync(devices, cancellationToken).ConfigureAwait(false);
            }

            return removed;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<List<TrustedDevice>> LoadInternalAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(_devicesFilePath))
        {
            return [];
        }

        var json = await File.ReadAllTextAsync(_devicesFilePath, cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Deserialize<List<TrustedDevice>>(json, JsonOptions) ?? [];
    }

    private async Task SaveInternalAsync(List<TrustedDevice> devices, CancellationToken cancellationToken)
    {
        var dir = Path.GetDirectoryName(_devicesFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(devices, JsonOptions);
        await File.WriteAllTextAsync(_devicesFilePath, json, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>
/// JSON-persisted store for session history records.
/// </summary>
public sealed class LocalSessionHistoryStore : ISessionHistoryStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _historyFilePath;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public LocalSessionHistoryStore(string? storageRoot = null, string fileName = "session-history.json")
    {
        var root = storageRoot ?? LocalDeviceIdentityStore.GetDefaultStorageRoot();
        _historyFilePath = Path.Combine(root, fileName);
    }

    public async Task<IReadOnlyList<SessionHistoryRecord>> GetHistoryAsync(CancellationToken cancellationToken = default)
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

    public async Task AddRecordAsync(SessionHistoryRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var items = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            items.Insert(0, record);
            if (items.Count > 200)
            {
                items.RemoveRange(200, items.Count - 200);
            }

            await SaveInternalAsync(items, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task ClearHistoryAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (File.Exists(_historyFilePath))
            {
                File.Delete(_historyFilePath);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<List<SessionHistoryRecord>> LoadInternalAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(_historyFilePath))
        {
            return [];
        }

        var json = await File.ReadAllTextAsync(_historyFilePath, cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Deserialize<List<SessionHistoryRecord>>(json, JsonOptions) ?? [];
    }

    private async Task SaveInternalAsync(List<SessionHistoryRecord> items, CancellationToken cancellationToken)
    {
        var dir = Path.GetDirectoryName(_historyFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(items, JsonOptions);
        await File.WriteAllTextAsync(_historyFilePath, json, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>
/// Local pairing preparation workflow. Remote cryptographic exchange is deferred until Signalling is wired.
/// </summary>
public sealed class LocalPairingWorkflowService : IPairingWorkflowService
{
    public bool IsRemotePairingAvailable => false;

    public PairingTokenInfo CreateLocalPairingToken(TimeSpan? lifetime = null)
    {
        var now = DateTimeOffset.UtcNow;
        var duration = lifetime ?? TimeSpan.FromMinutes(10);
        if (duration <= TimeSpan.Zero)
        {
            duration = TimeSpan.FromMinutes(10);
        }

        return new PairingTokenInfo(
            Code: PairingCodeHelper.GenerateFormattedCode(),
            CreatedAtUtc: now,
            ExpiresAtUtc: now.Add(duration),
            Status: PairingCodeStatus.Active);
    }

    public bool ValidatePairingCode(string? code) => PairingCodeHelper.IsValid(code);

    public Task<SessionActionResult> InitiatePairingAsync(string targetDeviceOrSessionId, string pairingCode, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(targetDeviceOrSessionId))
        {
            return Task.FromResult(new SessionActionResult(false, "Target Device ID or Session ID is required."));
        }

        if (!ValidatePairingCode(pairingCode))
        {
            return Task.FromResult(new SessionActionResult(false, "Pairing code must be 8 valid characters (XXXX-XXXX)."));
        }

        return Task.FromResult(new SessionActionResult(
            IsSuccess: false,
            Message: "Pairing token validated locally. Remote device verification requires Signalling & Auth (next phase).",
            IsTransportUnavailable: true));
    }
}

/// <summary>
/// Evaluates local device readiness and reports unconfigured network/media pipelines honestly.
/// </summary>
public sealed class LocalDiagnosticsService : IDiagnosticsService
{
    private readonly IDeviceIdentityStore _identityStore;
    private readonly ITrustedDeviceStore _trustedDeviceStore;

    public LocalDiagnosticsService(IDeviceIdentityStore identityStore, ITrustedDeviceStore trustedDeviceStore)
    {
        _identityStore = identityStore;
        _trustedDeviceStore = trustedDeviceStore;
    }

    public async Task<IReadOnlyList<DiagnosticCheckItem>> RunChecksAsync(CancellationToken cancellationToken = default)
    {
        var checks = new List<DiagnosticCheckItem>();

        try
        {
            var identity = await _identityStore.GetOrCreateIdentityAsync(cancellationToken).ConfigureAwait(false);
            checks.Add(new DiagnosticCheckItem(
                "Permanent Device Identity",
                "Security",
                DiagnosticCheckStatus.Passed,
                $"Initialized ({identity.ShortThumbprint})"));
        }
        catch (Exception ex)
        {
            checks.Add(new DiagnosticCheckItem(
                "Permanent Device Identity",
                "Security",
                DiagnosticCheckStatus.Warning,
                $"Identity store error: {ex.Message}"));
        }

        try
        {
            var devices = await _trustedDeviceStore.GetTrustedDevicesAsync(cancellationToken).ConfigureAwait(false);
            checks.Add(new DiagnosticCheckItem(
                "Trusted Device Store",
                "Security",
                DiagnosticCheckStatus.Passed,
                $"{devices.Count} device record(s) persisted locally."));
        }
        catch (Exception ex)
        {
            checks.Add(new DiagnosticCheckItem(
                "Trusted Device Store",
                "Security",
                DiagnosticCheckStatus.Warning,
                $"Trust store error: {ex.Message}"));
        }

        checks.Add(new DiagnosticCheckItem(
            "ASP.NET Core Signalling",
            "Network",
            DiagnosticCheckStatus.NotConfigured,
            "Signalling client & server coordination not enabled in this phase."));

        checks.Add(new DiagnosticCheckItem(
            "WebRTC ICE (STUN / TURN)",
            "Network",
            DiagnosticCheckStatus.NotConfigured,
            "Cross-network peer transport not enabled in this phase."));

        checks.Add(new DiagnosticCheckItem(
            "Screen Capture & Remote Input",
            "Media & Input",
            DiagnosticCheckStatus.NotConfigured,
            "Screen streaming and authorized input injection are deferred to upcoming phases."));

        return checks;
    }
}
