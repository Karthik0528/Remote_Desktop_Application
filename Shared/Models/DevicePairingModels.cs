using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Shared.Enums;

namespace Shared.Models;

/// <summary>
/// Cryptographically random, time-limited pairing token helper and permanent device identity models.
/// </summary>
public static partial class PairingCodeHelper
{
    // Base32 alphabet excluding ambiguous characters (0, O, 1, I, L).
    private const string Alphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";

    [GeneratedRegex(@"^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{8}$", RegexOptions.Compiled)]
    private static partial Regex EightCharCodeRegex();

    /// <summary>
    /// Generates an 8-character cryptographically random pairing code formatted as XXXX-XXXX.
    /// </summary>
    public static string GenerateFormattedCode()
    {
        Span<char> chars = stackalloc char[8];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = Alphabet[RandomNumberGenerator.GetInt32(0, Alphabet.Length)];
        }

        return $"{chars[..4].ToString()}-{chars[4..8].ToString()}";
    }

    public static string Normalize(string? rawCode)
    {
        if (string.IsNullOrWhiteSpace(rawCode))
        {
            return string.Empty;
        }

        Span<char> buffer = stackalloc char[rawCode.Length];
        var index = 0;
        foreach (var ch in rawCode)
        {
            if (ch is '-' or ' ')
            {
                continue;
            }

            buffer[index++] = char.ToUpperInvariant(ch);
        }

        return new string(buffer[..index]);
    }

    public static bool IsValid(string? rawCode) =>
        EightCharCodeRegex().IsMatch(Normalize(rawCode));

    public static string Format(string? rawCode)
    {
        var normalized = Normalize(rawCode);
        if (!EightCharCodeRegex().IsMatch(normalized))
        {
            return rawCode?.Trim() ?? string.Empty;
        }

        return $"{normalized[..4]}-{normalized[4..8]}";
    }
}

/// <summary>
/// Permanent cryptographic identity assigned to this Host or Controller installation.
/// </summary>
public sealed record DeviceIdentity(
    string DeviceId,
    string DisplayName,
    string Platform,
    string PublicKeyThumbprint,
    DateTimeOffset CreatedAtUtc,
    string PublicKeySpkiBase64 = "")
{
    public string ShortThumbprint => PublicKeyThumbprint.Length >= 16
        ? $"{PublicKeyThumbprint[..8]}:{PublicKeyThumbprint[8..16]}"
        : PublicKeyThumbprint;
}

/// <summary>
/// Persisted authorization record for a paired remote device.
/// </summary>
public sealed record TrustedDevice(
    string DeviceId,
    string DeviceName,
    string Platform,
    string PublicKeyThumbprint,
    DeviceTrustState TrustState,
    DeviceOnlineStatus OnlineStatus,
    bool AllowViewScreen,
    bool AllowRemoteInput,
    DateTimeOffset PairedAtUtc,
    DateTimeOffset? LastSeenAtUtc = null,
    DateTimeOffset? RevokedAtUtc = null)
{
    public string ShortThumbprint => PublicKeyThumbprint.Length >= 12
        ? PublicKeyThumbprint[..12]
        : PublicKeyThumbprint;

    public string LastConnectedDisplay => LastSeenAtUtc is DateTimeOffset seen
        ? seen.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
        : "Never";

    public bool IsActiveTrust => TrustState == DeviceTrustState.Trusted;
}

/// <summary>
/// Represents a generated one-time pairing token with explicit expiration.
/// </summary>
public sealed record PairingTokenInfo(
    string Code,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    PairingCodeStatus Status)
{
    public bool IsExpired(DateTimeOffset utcNow) => utcNow >= ExpiresAtUtc;

    public string ExpirySummary => Status == PairingCodeStatus.Active
        ? $"Expires at {ExpiresAtUtc.ToLocalTime():HH:mm:ss}"
        : Status.ToString();
}

/// <summary>
/// Recorded historical remote session metadata for audit visibility.
/// </summary>
public sealed record SessionHistoryRecord(
    string RecordId,
    string PeerDeviceName,
    string PeerDeviceId,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset? EndedAtUtc,
    SessionOutcome Outcome,
    RemoteControlPermission HighestPermission,
    string Notes)
{
    public string StartedLocalDisplay => StartedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
}

/// <summary>
/// Local readiness or transport configuration diagnostic result.
/// </summary>
public sealed record DiagnosticCheckItem(
    string Name,
    string Category,
    DiagnosticCheckStatus Status,
    string Detail);
