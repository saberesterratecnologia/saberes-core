using System.Security.Cryptography;
using AspNetCore.LegacyAuthCookieCompat;

namespace Saberes.Autogestion.Tests;

/// <summary>
/// Random machineKey-shaped test keys (64-byte HMACSHA1 validation key, 24-byte AES decryption key, like the CRM's)
/// and a ticket issuer that mimics the legacy CRM (.NET Framework 4.8, Framework20SP1 crypto, SHA1 + AES).
/// </summary>
public sealed class TestKeys
{
    public const int PathHash = 1320851634;

    public string ValidationKeyHex { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(64));
    public string DecryptionKeyHex { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));

    /// <summary>Issues a cookie value as the CRM would, optionally with IsolateApps-derived keys.</summary>
    public string Issue(string name, DateTime issuedUtc, DateTime expiresUtc, bool isolateApps = false)
    {
        var decryption = Convert.FromHexString(DecryptionKeyHex);
        var validation = Convert.FromHexString(ValidationKeyHex);
        if (isolateApps)
        {
            decryption = FormsTicketReader.ApplyIsolateApps(decryption, PathHash);
            validation = FormsTicketReader.ApplyIsolateApps(validation, PathHash);
        }

        var encryptor = new LegacyFormsAuthenticationTicketEncryptor(decryption, validation, ShaVersion.Sha1);
        var ticket = new FormsAuthenticationTicket(2, name, issuedUtc, expiresUtc, true, "", "/");
        return encryptor.Encrypt(ticket);
    }
}
