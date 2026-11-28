using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Shared.Enums;

namespace Shared.Models;

/// <summary>
/// Generates, normalizes, and validates 9-digit formatted session identifiers (XXX-XXX-XXX).
/// </summary>
public static partial class SessionIdHelper
{
    [GeneratedRegex(@"^\d{9}$", RegexOptions.Compiled)]
    private static partial Regex NineDigitsRegex();

    /// <summary>
    /// Generates a cryptographically random 9-digit session ID formatted as XXX-XXX-XXX.
    /// </summary>
    public static string GenerateFormattedId()
    {
        Span<char> digits = stackalloc char[9];
        for (var i = 0; i < digits.Length; i++)
        {
            digits[i] = (char)('0' + RandomNumberGenerator.GetInt32(0, 10));
        }

        return $"{digits[..3].ToString()}-{digits[3..6].ToString()}-{digits[6..9].ToString()}";
    }

    /// <summary>
    /// Strips spaces and hyphens from a user-supplied session ID.
    /// </summary>
    public static string Normalize(string? rawSessionId)
    {
        if (string.IsNullOrWhiteSpace(rawSessionId))
        {
            return string.Empty;
        }

        Span<char> buffer = stackalloc char[rawSessionId.Length];
        var index = 0;
        foreach (var ch in rawSessionId)
        {
            if (ch is '-' or ' ')
            {
                continue;
            }

            buffer[index++] = ch;
        }

        return new string(buffer[..index]);
    }

    /// <summary>
    /// Validates whether the input represents a 9-digit numeric session ID.
    /// </summary>
    public static bool IsValid(string? rawSessionId)
    {
        var normalized = Normalize(rawSessionId);
        return NineDigitsRegex().IsMatch(normalized);
    }

    /// <summary>
    /// Formats a valid 9-digit session ID into XXX-XXX-XXX form, or returns the trimmed input if invalid.
    /// </summary>
    public static string Format(string? rawSessionId)
    {
        var normalized = Normalize(rawSessionId);
        if (!NineDigitsRegex().IsMatch(normalized))
        {
            return rawSessionId?.Trim() ?? string.Empty;
        }

        return $"{normalized[..3]}-{normalized[3..6]}-{normalized[6..9]}";
    }
}

/// <summary>
/// Details of a pending remote connection awaiting explicit host consent.
/// </summary>
public sealed record IncomingConnectionRequest(
    string RequestId,
    string ControllerDeviceName,
    string ControllerPlatform,
    string EndpointSummary,
    bool RequestedRemoteControl,
    DateTimeOffset RequestedAtUtc,
    string ControllerDeviceId = "",
    string ControllerThumbprint = "",
    bool PairingVerified = false,
    bool IsTrustedDevice = false);

/// <summary>
/// Metadata describing the currently connected peer device.
/// </summary>
public sealed record ConnectedDeviceInfo(
    string DeviceName,
    string Platform,
    TransportPath TransportPath,
    DateTimeOffset ConnectedAtUtc,
    RemoteControlPermission Permission);

/// <summary>
/// Real-time telemetry metrics displayed in the Controller and Host status panels.
/// </summary>
public sealed record SessionMetrics(
    int? LatencyMs,
    double? FramesPerSecond,
    double? BitrateMbps,
    string VideoResolution,
    TransportPath TransportPath,
    long FramesDropped = 0,
    double? EncodeMs = null,
    double? ProcessCpuPercent = null,
    double? ProcessMemoryMb = null,
    double? BufferKilobytes = null)
{
    public static SessionMetrics Empty { get; } = new(null, null, null, "-- x --", TransportPath.None);
}

/// <summary>
/// Timestamped event recorded for local user visibility and auditability.
/// </summary>
public sealed record ActivityLogEntry(
    DateTimeOffset TimestampLocal,
    string Category,
    string Message)
{
    public string FormattedTime => TimestampLocal.ToString("HH:mm:ss");
}
