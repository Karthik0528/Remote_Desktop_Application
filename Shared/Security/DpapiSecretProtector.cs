using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace Shared.Security;

/// <summary>
/// Abstraction for encrypting and decrypting sensitive local secrets at rest.
/// </summary>
public interface ISecretProtector
{
    byte[] Protect(byte[] plaintext, string purpose);
    byte[] Unprotect(byte[] protectedBytes, string purpose);
}

/// <summary>
/// Windows DPAPI secret protector scoped to the current Windows user account.
/// </summary>
public sealed class WindowsDpapiSecretProtector : ISecretProtector
{
    public byte[] Protect(byte[] plaintext, string purpose)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentException.ThrowIfNullOrWhiteSpace(purpose);

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows DPAPI credential protection requires Windows.");
        }

        return ProtectWindows(plaintext, purpose);
    }

    public byte[] Unprotect(byte[] protectedBytes, string purpose)
    {
        ArgumentNullException.ThrowIfNull(protectedBytes);
        ArgumentException.ThrowIfNullOrWhiteSpace(purpose);

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows DPAPI credential protection requires Windows.");
        }

        return UnprotectWindows(protectedBytes, purpose);
    }

    [SupportedOSPlatform("windows")]
    private static byte[] ProtectWindows(byte[] plaintext, string purpose)
    {
        var entropy = SHA256.HashData(Encoding.UTF8.GetBytes($"RemoteDesktop.DPAPI.{purpose}"));
        return ProtectedData.Protect(plaintext, entropy, DataProtectionScope.CurrentUser);
    }

    [SupportedOSPlatform("windows")]
    private static byte[] UnprotectWindows(byte[] protectedBytes, string purpose)
    {
        var entropy = SHA256.HashData(Encoding.UTF8.GetBytes($"RemoteDesktop.DPAPI.{purpose}"));
        return ProtectedData.Unprotect(protectedBytes, entropy, DataProtectionScope.CurrentUser);
    }
}
