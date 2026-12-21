namespace Saberes.Autogestion.Tests;

public class FormsTicketReaderTests
{
    private static readonly DateTime Now = new(2026, 12, 21, 15, 0, 0, DateTimeKind.Utc);
    private readonly TestKeys _keys = new();

    private FormsTicketReader Reader(bool isolateApps = false) => new(new LegacyAuthOptions
    {
        ValidationKey = _keys.ValidationKeyHex,
        DecryptionKey = _keys.DecryptionKeyHex,
        IsolateAppsPathHash = isolateApps ? TestKeys.PathHash : null,
    });

    [Fact]
    public void Valid_ticket_returns_the_ticket_name()
    {
        var cookie = _keys.Issue("alumna@example.com", Now.AddMinutes(-5), Now.AddMinutes(25));

        var result = Reader().Read(cookie, Now);

        Assert.Equal(TicketStatus.Valid, result.Status);
        Assert.Equal("alumna@example.com", result.UserName);
    }

    [Fact]
    public void IsolateApps_ticket_is_read_with_IsolateApps_derivation()
    {
        var cookie = _keys.Issue("alumna@example.com", Now.AddMinutes(-5), Now.AddMinutes(25), isolateApps: true);

        Assert.Equal(TicketStatus.Valid, Reader(isolateApps: true).Read(cookie, Now).Status);
        Assert.Equal(TicketStatus.Invalid, Reader(isolateApps: false).Read(cookie, Now).Status);
    }

    [Fact]
    public void Plain_ticket_is_rejected_when_IsolateApps_derivation_is_configured()
    {
        var cookie = _keys.Issue("alumna@example.com", Now.AddMinutes(-5), Now.AddMinutes(25));

        Assert.Equal(TicketStatus.Invalid, Reader(isolateApps: true).Read(cookie, Now).Status);
    }

    [Fact]
    public void IsolateApps_overwrites_the_first_four_bytes_with_the_little_endian_path_hash()
    {
        var key = Enumerable.Repeat((byte)0xAA, 24).ToArray();

        var derived = FormsTicketReader.ApplyIsolateApps(key, TestKeys.PathHash);

        Assert.Equal(BitConverter.GetBytes(TestKeys.PathHash), derived[..4]);
        Assert.Equal(key[4..], derived[4..]);
        Assert.All(key, b => Assert.Equal(0xAA, b)); // input untouched
    }

    [Fact]
    public void Expired_ticket_is_rejected()
    {
        var cookie = _keys.Issue("alumna@example.com", Now.AddMinutes(-40), Now.AddMinutes(-10));

        var result = Reader().Read(cookie, Now);

        Assert.Equal(TicketStatus.Expired, result.Status);
        Assert.Null(result.UserName);
    }

    [Fact]
    public void Ticket_signed_with_other_keys_is_rejected()
    {
        var cookie = new TestKeys().Issue("intruso@example.com", Now.AddMinutes(-5), Now.AddMinutes(25));

        var result = Reader().Read(cookie, Now);

        Assert.Equal(TicketStatus.Invalid, result.Status);
        Assert.Null(result.UserName);
    }

    [Fact]
    public void Tampered_ticket_is_rejected()
    {
        var cookie = _keys.Issue("alumna@example.com", Now.AddMinutes(-5), Now.AddMinutes(25));
        var flipped = cookie[10] == '0' ? '1' : '0';
        var tampered = cookie[..10] + flipped + cookie[11..];

        Assert.Equal(TicketStatus.Invalid, Reader().Read(tampered, Now).Status);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Missing_cookie_is_reported_as_missing(string? cookie)
    {
        Assert.Equal(TicketStatus.Missing, Reader().Read(cookie, Now).Status);
    }

    [Theory]
    [InlineData("not-hex")]
    [InlineData("ABCD")]
    public void Garbage_cookie_is_rejected(string cookie)
    {
        Assert.Equal(TicketStatus.Invalid, Reader().Read(cookie, Now).Status);
    }

    [Theory]
    [InlineData("", "00")]
    [InlineData("zz", "00")]
    public void Missing_or_malformed_keys_fail_at_construction(string validation, string decryption)
    {
        Assert.ThrowsAny<Exception>(() => new FormsTicketReader(new LegacyAuthOptions
        {
            ValidationKey = validation,
            DecryptionKey = decryption,
        }));
    }
}
