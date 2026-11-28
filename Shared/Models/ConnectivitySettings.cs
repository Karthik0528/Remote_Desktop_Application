using System.Text.Json;
using System.Text.Json.Serialization;
using Shared.Security;

namespace Shared.Models;

/// <summary>
/// Configurable Signalling, TLS pinning, and STUN/TURN ICE server settings.
/// </summary>
public sealed record ConnectivitySettings(
    string SignallingServerUrl,
    string? PinnedServerCertThumbprint,
    List<string> StunServers,
    string? TurnServerUrl,
    string? TurnUsername,
    [property: JsonIgnore] string? TurnCredential = null)
{
    public static ConnectivitySettings CreateDefault() => new(
        SignallingServerUrl: "http://localhost:5241",
        PinnedServerCertThumbprint: null,
        StunServers:
        [
            "stun:stun.l.google.com:19302",
            "stun:stun.cloudflare.com:3478"
        ],
        TurnServerUrl: null,
        TurnUsername: null,
        TurnCredential: null);
}

/// <summary>
/// Persists connectivity settings locally while sealing optional TURN credentials with Windows DPAPI.
/// </summary>
public sealed class LocalConnectivitySettingsStore
{
    private const string TurnPurpose = "ConnectivitySettings.TurnCredential";
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _settingsFilePath;
    private readonly string _turnSecretFilePath;
    private readonly ISecretProtector _secretProtector;

    public LocalConnectivitySettingsStore(string? storageRoot = null, ISecretProtector? secretProtector = null)
    {
        var root = storageRoot ?? LocalDeviceIdentityStore.GetDefaultStorageRoot();
        _settingsFilePath = Path.Combine(root, "connectivity-settings.json");
        _turnSecretFilePath = Path.Combine(root, "turn-credential.dpapi");
        _secretProtector = secretProtector ?? new WindowsDpapiSecretProtector();
    }

    public async Task<ConnectivitySettings> LoadAsync(CancellationToken cancellationToken = default)
    {
        ConnectivitySettings? loaded = null;
        if (File.Exists(_settingsFilePath))
        {
            var json = await File.ReadAllTextAsync(_settingsFilePath, cancellationToken).ConfigureAwait(false);
            loaded = JsonSerializer.Deserialize<ConnectivitySettings>(json, JsonOptions);
        }

        var settings = loaded ?? ConnectivitySettings.CreateDefault();
        if (settings.StunServers is null || settings.StunServers.Count == 0)
        {
            settings = settings with { StunServers = ConnectivitySettings.CreateDefault().StunServers };
        }

        if (File.Exists(_turnSecretFilePath))
        {
            var protectedBytes = await File.ReadAllBytesAsync(_turnSecretFilePath, cancellationToken).ConfigureAwait(false);
            var plainBytes = _secretProtector.Unprotect(protectedBytes, TurnPurpose);
            try
            {
                settings = settings with { TurnCredential = System.Text.Encoding.UTF8.GetString(plainBytes) };
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(plainBytes);
            }
        }

        return settings;
    }

    public async Task SaveAsync(ConnectivitySettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var dir = Path.GetDirectoryName(_settingsFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var sanitized = settings with { TurnCredential = null };
        var json = JsonSerializer.Serialize(sanitized, JsonOptions);
        await File.WriteAllTextAsync(_settingsFilePath, json, cancellationToken).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(settings.TurnCredential))
        {
            var plainBytes = System.Text.Encoding.UTF8.GetBytes(settings.TurnCredential);
            try
            {
                var protectedBytes = _secretProtector.Protect(plainBytes, TurnPurpose);
                await File.WriteAllBytesAsync(_turnSecretFilePath, protectedBytes, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(plainBytes);
            }
        }
        else if (File.Exists(_turnSecretFilePath))
        {
            File.Delete(_turnSecretFilePath);
        }
    }
}
