using System.Security.Cryptography;
using System.Text;
using Shared.Enums;

namespace Shared.Security;

/// <summary>
/// Stored hashed representation of a single-use, expiring pairing token with brute-force lockout.
/// </summary>
public sealed class SingleUsePairingToken
{
    public const int MaxFailedAttempts = 5;

    private readonly byte[] _salt;
    private readonly byte[] _hash;

    public SingleUsePairingToken(
        string tokenId,
        string hostDeviceId,
        string formattedCode,
        DateTimeOffset createdAtUtc,
        DateTimeOffset expiresAtUtc)
    {
        TokenId = tokenId;
        HostDeviceId = hostDeviceId;
        CreatedAtUtc = createdAtUtc;
        ExpiresAtUtc = expiresAtUtc;
        Status = PairingCodeStatus.Active;

        _salt = RandomNumberGenerator.GetBytes(16);
        _hash = HashCode(Models.PairingCodeHelper.Normalize(formattedCode), _salt);
    }

    public string TokenId { get; }
    public string HostDeviceId { get; }
    public DateTimeOffset CreatedAtUtc { get; }
    public DateTimeOffset ExpiresAtUtc { get; }
    public PairingCodeStatus Status { get; private set; }
    public int FailedAttempts { get; private set; }

    public PairingValidationResult TryVerifyAndConsume(string? candidateCode, DateTimeOffset utcNow)
    {
        if (Status == PairingCodeStatus.Used)
        {
            return new PairingValidationResult(false, PairingCodeStatus.Used, "Pairing code has already been used.");
        }

        if (Status == PairingCodeStatus.Cancelled)
        {
            return new PairingValidationResult(false, PairingCodeStatus.Cancelled, "Pairing code was cancelled by the Host.");
        }

        if (utcNow >= ExpiresAtUtc || Status == PairingCodeStatus.Expired)
        {
            Status = PairingCodeStatus.Expired;
            return new PairingValidationResult(false, PairingCodeStatus.Expired, "Pairing code has expired. Generate a new code on the Host.");
        }

        var normalized = Models.PairingCodeHelper.Normalize(candidateCode);
        if (!Models.PairingCodeHelper.IsValid(normalized))
        {
            FailedAttempts++;
            CheckLockout();
            return new PairingValidationResult(false, Status, "Invalid pairing code format.");
        }

        var candidateHash = HashCode(normalized, _salt);
        var match = CryptographicOperations.FixedTimeEquals(candidateHash, _hash);
        CryptographicOperations.ZeroMemory(candidateHash);

        if (!match)
        {
            FailedAttempts++;
            CheckLockout();
            var message = Status == PairingCodeStatus.Cancelled
                ? "Too many invalid pairing attempts. Pairing code has been locked and invalidated."
                : "Incorrect pairing code.";
            return new PairingValidationResult(false, Status, message);
        }

        Status = PairingCodeStatus.Used;
        return new PairingValidationResult(true, PairingCodeStatus.Used, "Pairing code verified.");
    }

    public void Cancel()
    {
        if (Status == PairingCodeStatus.Active)
        {
            Status = PairingCodeStatus.Cancelled;
        }
    }

    private void CheckLockout()
    {
        if (FailedAttempts >= MaxFailedAttempts)
        {
            Status = PairingCodeStatus.Cancelled;
        }
    }

    private static byte[] HashCode(string normalizedCode, byte[] salt)
    {
        var codeBytes = Encoding.UTF8.GetBytes(normalizedCode);
        var combined = new byte[salt.Length + codeBytes.Length];
        Buffer.BlockCopy(salt, 0, combined, 0, salt.Length);
        Buffer.BlockCopy(codeBytes, 0, combined, salt.Length, codeBytes.Length);
        try
        {
            return SHA256.HashData(combined);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
        }
    }
}

public sealed record PairingValidationResult(
    bool IsValid,
    PairingCodeStatus ResultingStatus,
    string Message);
