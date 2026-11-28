using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Shared.Security;
using Shared.Services;

namespace Shared.Models;

/// <summary>
/// Named network profile storing Signalling, TLS pinning, and STUN/TURN configuration preferences.
/// Sensitive TURN credentials are stored separately via Windows DPAPI and never serialized to JSON.
/// </summary>
public sealed record NetworkProfile(
    string ProfileId,
    string Name,
    string SignallingServerUrl,
    string? PinnedServerCertThumbprint,
    List<string> StunServers,
    string? TurnServerUrl,
    string? TurnUsername,
    bool IsDefault,
    DateTimeOffset UpdatedAtUtc,
    [property: JsonIgnore] string? TurnCredential = null)
{
    public ConnectivitySettings ToConnectivitySettings() => new(
        SignallingServerUrl,
        PinnedServerCertThumbprint,
        StunServers ?? [],
        TurnServerUrl,
        TurnUsername,
        TurnCredential);

    public string Summary => $"{SignallingServerUrl} • STUN({StunServers?.Count ?? 0})" +
                             (string.IsNullOrWhiteSpace(TurnServerUrl) ? string.Empty : " • TURN");
}

public sealed record NetworkProfileValidationResult(bool IsValid, string ErrorMessage);

public static class NetworkProfileValidator
{
    public static NetworkProfileValidationResult Validate(NetworkProfile? profile)
    {
        if (profile is null)
        {
            return new NetworkProfileValidationResult(false, "Network profile is required.");
        }

        if (string.IsNullOrWhiteSpace(profile.Name))
        {
            return new NetworkProfileValidationResult(false, "Profile name cannot be empty.");
        }

        if (!Uri.TryCreate(profile.SignallingServerUrl?.Trim(), UriKind.Absolute, out var sigUri) ||
            (sigUri.Scheme != Uri.UriSchemeHttp && sigUri.Scheme != Uri.UriSchemeHttps))
        {
            return new NetworkProfileValidationResult(false, "Signalling URL must be a valid http:// or https:// URI.");
        }

        if (sigUri.Scheme != Uri.UriSchemeHttps && !sigUri.IsLoopback)
        {
            return new NetworkProfileValidationResult(false, "HTTPS is required for non-local Signalling endpoints.");
        }

        var pin = TlsValidationHttpClientFactory.NormalizeThumbprint(profile.PinnedServerCertThumbprint);
        if (!string.IsNullOrEmpty(pin))
        {
            if (pin.Length != 64 || !IsHex(pin))
            {
                return new NetworkProfileValidationResult(false, "Pinned TLS certificate thumbprint must be a 64-character SHA-256 hex string.");
            }
        }

        if (profile.StunServers is not null)
        {
            foreach (var stun in profile.StunServers.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                var trimmed = stun.Trim();
                if ((!trimmed.StartsWith("stun:", StringComparison.OrdinalIgnoreCase) &&
                     !trimmed.StartsWith("stuns:", StringComparison.OrdinalIgnoreCase)) ||
                    !StunProbeClient.TryParseStunUri(trimmed, out _, out _))
                {
                    return new NetworkProfileValidationResult(false, $"Invalid STUN server URI: '{stun}'.");
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(profile.TurnServerUrl))
        {
            var turnTrim = profile.TurnServerUrl.Trim();
            if (!turnTrim.StartsWith("turn:", StringComparison.OrdinalIgnoreCase) &&
                !turnTrim.StartsWith("turns:", StringComparison.OrdinalIgnoreCase))
            {
                return new NetworkProfileValidationResult(false, "TURN URL must begin with turn: or turns:.");
            }
        }

        return new NetworkProfileValidationResult(true, "Valid");
    }

    private static bool IsHex(string s)
    {
        foreach (var c in s)
        {
            if (!Uri.IsHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }
}

public interface INetworkProfileStore
{
    Task<IReadOnlyList<NetworkProfile>> GetProfilesAsync(CancellationToken cancellationToken = default);
    Task<NetworkProfile> SaveProfileAsync(NetworkProfile profile, CancellationToken cancellationToken = default);
    Task<bool> DeleteProfileAsync(string profileId, CancellationToken cancellationToken = default);
    Task<bool> SetDefaultProfileAsync(string profileId, CancellationToken cancellationToken = default);
}

/// <summary>
/// Persists named network profiles in JSON with per-profile DPAPI encryption for optional TURN credentials.
/// </summary>
public sealed class LocalNetworkProfileStore : INetworkProfileStore
{
    private const string TurnPurposePrefix = "NetworkProfile.TurnCredential.";
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _rootDir;
    private readonly string _profilesFilePath;
    private readonly ISecretProtector _secretProtector;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public LocalNetworkProfileStore(string? storageRoot = null, ISecretProtector? secretProtector = null)
    {
        _rootDir = storageRoot ?? LocalDeviceIdentityStore.GetDefaultStorageRoot();
        _profilesFilePath = Path.Combine(_rootDir, "network-profiles.json");
        _secretProtector = secretProtector ?? new WindowsDpapiSecretProtector();
    }

    public async Task<IReadOnlyList<NetworkProfile>> GetProfilesAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var list = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            if (list.Count == 0)
            {
                var def = CreateDefaultProfile();
                list.Add(def);
                await SaveInternalAsync(list, cancellationToken).ConfigureAwait(false);
            }

            var hydrated = new List<NetworkProfile>(list.Count);
            foreach (var item in list)
            {
                var cred = LoadSecret(item.ProfileId);
                hydrated.Add(item with { TurnCredential = cred });
            }

            return hydrated;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<NetworkProfile> SaveProfileAsync(NetworkProfile profile, CancellationToken cancellationToken = default)
    {
        var validation = NetworkProfileValidator.Validate(profile);
        if (!validation.IsValid)
        {
            throw new ArgumentException(validation.ErrorMessage, nameof(profile));
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var list = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            var id = string.IsNullOrWhiteSpace(profile.ProfileId) ? Guid.NewGuid().ToString("N") : profile.ProfileId.Trim();
            var normalized = profile with
            {
                ProfileId = id,
                Name = profile.Name.Trim(),
                SignallingServerUrl = profile.SignallingServerUrl.Trim(),
                PinnedServerCertThumbprint = string.IsNullOrWhiteSpace(profile.PinnedServerCertThumbprint)
                    ? null
                    : TlsValidationHttpClientFactory.NormalizeThumbprint(profile.PinnedServerCertThumbprint),
                TurnServerUrl = string.IsNullOrWhiteSpace(profile.TurnServerUrl) ? null : profile.TurnServerUrl.Trim(),
                TurnUsername = string.IsNullOrWhiteSpace(profile.TurnUsername) ? null : profile.TurnUsername.Trim(),
                UpdatedAtUtc = DateTimeOffset.UtcNow,
                IsDefault = profile.IsDefault || list.Count == 0
            };

            if (normalized.IsDefault)
            {
                for (var i = 0; i < list.Count; i++)
                {
                    list[i] = list[i] with { IsDefault = false };
                }
            }

            var storedCopy = normalized with { TurnCredential = null };
            var idx = list.FindIndex(p => string.Equals(p.ProfileId, id, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                list[idx] = storedCopy;
            }
            else
            {
                list.Add(storedCopy);
            }

            if (!list.Any(p => p.IsDefault) && list.Count > 0)
            {
                list[0] = list[0] with { IsDefault = true };
            }

            await SaveInternalAsync(list, cancellationToken).ConfigureAwait(false);
            SaveSecret(id, profile.TurnCredential);
            return normalized;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> DeleteProfileAsync(string profileId, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var list = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            if (list.Count <= 1)
            {
                return false;
            }

            var removed = list.RemoveAll(p => string.Equals(p.ProfileId, profileId, StringComparison.OrdinalIgnoreCase)) > 0;
            if (!removed)
            {
                return false;
            }

            if (!list.Any(p => p.IsDefault) && list.Count > 0)
            {
                list[0] = list[0] with { IsDefault = true };
            }

            await SaveInternalAsync(list, cancellationToken).ConfigureAwait(false);
            DeleteSecret(profileId);
            return true;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> SetDefaultProfileAsync(string profileId, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var list = await LoadInternalAsync(cancellationToken).ConfigureAwait(false);
            var exists = list.Any(p => string.Equals(p.ProfileId, profileId, StringComparison.OrdinalIgnoreCase));
            if (!exists)
            {
                return false;
            }

            for (var i = 0; i < list.Count; i++)
            {
                list[i] = list[i] with
                {
                    IsDefault = string.Equals(list[i].ProfileId, profileId, StringComparison.OrdinalIgnoreCase)
                };
            }

            await SaveInternalAsync(list, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _gate.Release();
        }
    }

    private static NetworkProfile CreateDefaultProfile()
    {
        var defaults = ConnectivitySettings.CreateDefault();
        return new NetworkProfile(
            ProfileId: "default-local",
            Name: "Localhost Development",
            SignallingServerUrl: defaults.SignallingServerUrl,
            PinnedServerCertThumbprint: null,
            StunServers: defaults.StunServers,
            TurnServerUrl: null,
            TurnUsername: null,
            IsDefault: true,
            UpdatedAtUtc: DateTimeOffset.UtcNow);
    }

    private async Task<List<NetworkProfile>> LoadInternalAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(_profilesFilePath))
        {
            return [];
        }

        var json = await File.ReadAllTextAsync(_profilesFilePath, cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Deserialize<List<NetworkProfile>>(json, JsonOptions) ?? [];
    }

    private async Task SaveInternalAsync(List<NetworkProfile> profiles, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_rootDir);
        var json = JsonSerializer.Serialize(profiles, JsonOptions);
        await File.WriteAllTextAsync(_profilesFilePath, json, cancellationToken).ConfigureAwait(false);
    }

    private string GetSecretPath(string profileId) =>
        Path.Combine(_rootDir, $"turn-cred-{profileId}.dpapi");

    private string? LoadSecret(string profileId)
    {
        var path = GetSecretPath(profileId);
        if (!File.Exists(path))
        {
            return null;
        }

        var protectedBytes = File.ReadAllBytes(path);
        var plainBytes = _secretProtector.Unprotect(protectedBytes, $"{TurnPurposePrefix}{profileId}");
        try
        {
            return Encoding.UTF8.GetString(plainBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    private void SaveSecret(string profileId, string? credential)
    {
        var path = GetSecretPath(profileId);
        if (string.IsNullOrWhiteSpace(credential))
        {
            DeleteSecret(profileId);
            return;
        }

        Directory.CreateDirectory(_rootDir);
        var plainBytes = Encoding.UTF8.GetBytes(credential);
        try
        {
            var protectedBytes = _secretProtector.Protect(plainBytes, $"{TurnPurposePrefix}{profileId}");
            File.WriteAllBytes(path, protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    private void DeleteSecret(string profileId)
    {
        var path = GetSecretPath(profileId);
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }
}
