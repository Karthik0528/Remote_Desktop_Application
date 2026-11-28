using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Shared.Security;

/// <summary>
/// Builds HttpClient instances with strict TLS certificate validation and optional SHA-256 certificate pinning.
/// </summary>
public static class TlsValidationHttpClientFactory
{
    public static HttpClient Create(string? pinnedThumbprintSha256 = null, TimeSpan? timeout = null)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, certificate, _, sslPolicyErrors) =>
                    ValidateCertificate(certificate, sslPolicyErrors, pinnedThumbprintSha256)
            }
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = timeout ?? TimeSpan.FromSeconds(8)
        };
    }

    /// <summary>
    /// Validates TLS server certificates strictly.
    /// When no pin is provided, standard OS trust chain validation (SslPolicyErrors.None) is required.
    /// When a SHA-256 thumbprint pin is explicitly configured, the certificate thumbprint must match
    /// using fixed-time comparison; self-signed certificates are only accepted if they match that explicit pin.
    /// </summary>
    public static bool ValidateCertificate(
        X509Certificate? certificate,
        SslPolicyErrors sslPolicyErrors,
        string? pinnedThumbprintSha256)
    {
        if (certificate is null)
        {
            return false;
        }

        var normalizedPin = NormalizeThumbprint(pinnedThumbprintSha256);
        if (string.IsNullOrEmpty(normalizedPin))
        {
            return sslPolicyErrors == SslPolicyErrors.None;
        }

        var actualHex = certificate.GetCertHashString(HashAlgorithmName.SHA256);

        byte[] actualBytes;
        byte[] expectedBytes;
        try
        {
            actualBytes = Convert.FromHexString(actualHex);
            expectedBytes = Convert.FromHexString(normalizedPin);
        }
        catch (FormatException)
        {
            return false;
        }

        if (actualBytes.Length != expectedBytes.Length)
        {
            return false;
        }

        var pinMatches = CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
        if (!pinMatches)
        {
            return false;
        }

        // If the only policy issue is an untrusted root (e.g., pinned self-signed lab cert),
        // accept only when the exact SHA-256 pin matched; still reject name mismatch if not explicitly pinned for it.
        return sslPolicyErrors == SslPolicyErrors.None ||
               sslPolicyErrors == SslPolicyErrors.RemoteCertificateChainErrors;
    }

    public static string NormalizeThumbprint(string? rawThumbprint)
    {
        if (string.IsNullOrWhiteSpace(rawThumbprint))
        {
            return string.Empty;
        }

        Span<char> buffer = stackalloc char[rawThumbprint.Length];
        var index = 0;
        foreach (var ch in rawThumbprint)
        {
            if (ch is ':' or ' ' or '-')
            {
                continue;
            }

            buffer[index++] = char.ToUpperInvariant(ch);
        }

        return new string(buffer[..index]);
    }
}
