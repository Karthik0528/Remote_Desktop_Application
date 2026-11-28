using System.Security.Cryptography;
using System.Text;

namespace Shared.Security;

/// <summary>
/// Canonical payload formatting and ECDSA P-256 signature verification helpers.
/// </summary>
public static class AuthCryptoHelper
{
    public static byte[] BuildChallengePayload(
        string challengeId,
        string nonceBase64,
        string purpose,
        string deviceId,
        DateTimeOffset issuedAtUtc)
    {
        var canonical = $"{challengeId}|{nonceBase64}|{purpose}|{deviceId}|{issuedAtUtc.UtcTicks}";
        return Encoding.UTF8.GetBytes(canonical);
    }

    public static byte[] BuildSessionCommandPayload(
        string action,
        string sessionId,
        string hostDeviceId,
        DateTimeOffset timestampUtc)
    {
        var canonical = $"{action}|{sessionId}|{hostDeviceId}|{timestampUtc.UtcTicks}";
        return Encoding.UTF8.GetBytes(canonical);
    }

    public static string ComputeSpkiThumbprint(byte[] spkiBytes) =>
        Convert.ToHexString(SHA256.HashData(spkiBytes));

    public static bool TryVerifySignature(
        string publicKeySpkiBase64,
        string? expectedThumbprint,
        ReadOnlySpan<byte> payload,
        string signatureBase64,
        out string computedThumbprint,
        out string errorMessage)
    {
        computedThumbprint = string.Empty;

        if (string.IsNullOrWhiteSpace(publicKeySpkiBase64) || string.IsNullOrWhiteSpace(signatureBase64))
        {
            errorMessage = "Missing public key or cryptographic signature.";
            return false;
        }

        byte[] spkiBytes;
        byte[] signatureBytes;
        try
        {
            spkiBytes = Convert.FromBase64String(publicKeySpkiBase64);
            signatureBytes = Convert.FromBase64String(signatureBase64);
        }
        catch (FormatException)
        {
            errorMessage = "Malformed Base64 public key or signature.";
            return false;
        }

        computedThumbprint = ComputeSpkiThumbprint(spkiBytes);
        if (!string.IsNullOrWhiteSpace(expectedThumbprint) &&
            !string.Equals(computedThumbprint, expectedThumbprint, StringComparison.OrdinalIgnoreCase))
        {
            errorMessage = "Public key thumbprint does not match the registered device identity.";
            return false;
        }

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spkiBytes, out var bytesRead);
            if (bytesRead != spkiBytes.Length)
            {
                errorMessage = "Invalid SubjectPublicKeyInfo key encoding.";
                return false;
            }

            if (!ecdsa.VerifyData(payload, signatureBytes, HashAlgorithmName.SHA256))
            {
                errorMessage = "Cryptographic signature verification failed.";
                return false;
            }

            errorMessage = string.Empty;
            return true;
        }
        catch (CryptographicException)
        {
            errorMessage = "Unsupported or corrupted cryptographic public key.";
            return false;
        }
    }
}
