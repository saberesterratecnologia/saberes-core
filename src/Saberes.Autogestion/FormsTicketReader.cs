using AspNetCore.LegacyAuthCookieCompat;

namespace Saberes.Autogestion;

/// <summary>machineKey material of the legacy CRM. Keys are secrets: they come from the environment only.</summary>
public sealed class LegacyAuthOptions
{
    /// <summary>machineKey validationKey (hex, without the ",IsolateApps" modifier).</summary>
    public string ValidationKey { get; set; } = "";

    /// <summary>machineKey decryptionKey (hex, without the ",IsolateApps" modifier).</summary>
    public string DecryptionKey { get; set; } = "";

    /// <summary>
    /// When set, apply the legacy IsolateApps derivation: InvariantCultureIgnoreCase.GetHashCode(appVirtualPath)
    /// as computed by .NET Framework on the CRM server.
    /// </summary>
    public int? IsolateAppsPathHash { get; set; }
}

public enum TicketStatus { Missing, Invalid, Expired, Valid }

public sealed record TicketResult(TicketStatus Status, string? UserName = null, string? FailureType = null);

/// <summary>
/// Reads (never issues) the CRM's Forms authentication ticket: .NET Framework 4.8 without
/// httpRuntime targetFramework, i.e. Framework20SP1 crypto with HMACSHA1 validation and AES decryption.
/// </summary>
public sealed class FormsTicketReader
{
    private readonly LegacyFormsAuthenticationTicketEncryptor _encryptor;

    public FormsTicketReader(LegacyAuthOptions options)
    {
        var validation = Convert.FromHexString(options.ValidationKey);
        var decryption = Convert.FromHexString(options.DecryptionKey);
        if (validation.Length == 0 || decryption.Length == 0)
            throw new InvalidOperationException("LegacyAuth:ValidationKey and LegacyAuth:DecryptionKey are required.");

        if (options.IsolateAppsPathHash is int hash)
        {
            validation = ApplyIsolateApps(validation, hash);
            decryption = ApplyIsolateApps(decryption, hash);
        }

        _encryptor = new LegacyFormsAuthenticationTicketEncryptor(decryption, validation, ShaVersion.Sha1);
    }

    /// <summary>Legacy IsolateApps: the first four key bytes become the little-endian app path hash.</summary>
    public static byte[] ApplyIsolateApps(byte[] key, int pathHash)
    {
        var derived = (byte[])key.Clone();
        BitConverter.TryWriteBytes(derived.AsSpan(0, 4), pathHash);
        if (!BitConverter.IsLittleEndian) derived.AsSpan(0, 4).Reverse();
        return derived;
    }

    public TicketResult Read(string? cookieValue, DateTime utcNow)
    {
        if (string.IsNullOrEmpty(cookieValue)) return new(TicketStatus.Missing);

        FormsAuthenticationTicket? ticket;
        try
        {
            ticket = _encryptor.DecryptCookie(cookieValue);
        }
        catch (Exception ex)
        {
            return new(TicketStatus.Invalid, FailureType: ex.GetType().Name);
        }

        if (ticket is null || string.IsNullOrEmpty(ticket.Name)) return new(TicketStatus.Invalid, FailureType: "NoTicket");

        var expiresUtc = ticket.Expiration.Kind == DateTimeKind.Utc ? ticket.Expiration : ticket.Expiration.ToUniversalTime();
        if (expiresUtc <= utcNow) return new(TicketStatus.Expired);

        return new(TicketStatus.Valid, ticket.Name);
    }
}
