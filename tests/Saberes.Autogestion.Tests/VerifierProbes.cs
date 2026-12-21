using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using AspNetCore.LegacyAuthCookieCompat;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Logging;

namespace Saberes.Autogestion.Tests;

/// Independent re-implementation of .NET Framework 4.x FormsAuthentication.Encrypt on the legacy crypto path
/// (no httpRuntime targetFramework, protection=All, validation=SHA1, AES): FormsAuthenticationTicketSerializer
/// blob + HMACSHA1, AES-CBC zero IV over (KeySize/8 random bytes + data), PKCS7, + outer HMACSHA1, uppercase hex.
public static class FrameworkIssuer
{
    public static byte[] Serialize(string name, DateTime issueUtc, DateTime expUtc, string userData = "", string path = "/", byte[]? trailing = null)
    {
        var ms = new MemoryStream();
        var w = new BinaryWriter(ms);
        w.Write((byte)1); w.Write((byte)2);
        w.Write(issueUtc.Ticks); w.Write((byte)0xFE); w.Write(expUtc.Ticks);
        w.Write(true);
        foreach (var s in new[] { name, userData, path }) { w.Write7BitEncodedInt(s.Length); w.Write(Encoding.Unicode.GetBytes(s)); }
        w.Write((byte)0xFF);
        if (trailing != null) w.Write(trailing);
        return ms.ToArray();
    }

    public static byte[] Hmac(byte[] k, byte[] data) => HMACSHA1.HashData(k, data);

    public static byte[] Protect(byte[] blob, byte[] val, byte[] dec, bool innerMacOk = true)
    {
        var inner = Hmac(val, blob);
        if (!innerMacOk) inner[0] ^= 1;
        var data = blob.Concat(inner).ToArray();
        using var alg = Aes.Create();
        using var enc = alg.CreateEncryptor(dec, new byte[16]);
        var plain = RandomNumberGenerator.GetBytes(dec.Length).Concat(data).ToArray();
        var ct = enc.TransformFinalBlock(plain, 0, plain.Length);
        return ct.Concat(Hmac(val, ct)).ToArray();
    }

    public static byte[] IsolateApps(byte[] k0, int h)
    {
        var k = (byte[])k0.Clone();
        k[0] = (byte)(h & 0xff); k[1] = (byte)((h & 0xff00) >> 8); k[2] = (byte)((h & 0xff0000) >> 16); k[3] = (byte)((h >> 24) & 0xff);
        return k;
    }
}

public class VerifierProbes
{
    static readonly DateTime Now = new(2026, 12, 21, 15, 0, 0, DateTimeKind.Utc);
    readonly byte[] _val = RandomNumberGenerator.GetBytes(64);
    readonly byte[] _dec = RandomNumberGenerator.GetBytes(24);

    FormsTicketReader Reader(int? hash = null) => new(new LegacyAuthOptions
    { ValidationKey = Convert.ToHexString(_val), DecryptionKey = Convert.ToHexString(_dec), IsolateAppsPathHash = hash });

    string Cookie(DateTime exp, string name = "alumna@example.com", byte[]? val = null, byte[]? dec = null, byte[]? trailing = null, bool innerOk = true)
        => Convert.ToHexString(FrameworkIssuer.Protect(FrameworkIssuer.Serialize(name, Now.AddMinutes(-5), exp, trailing: trailing), val ?? _val, dec ?? _dec, innerOk));

    [Fact] public void P1_framework_format_cookie_is_valid()
    {
        var r = Reader().Read(Cookie(Now.AddMinutes(25)), Now);
        Assert.Equal(TicketStatus.Valid, r.Status); Assert.Equal("alumna@example.com", r.UserName);
    }

    [Fact] public void P2_framework_isolateapps_reference_derivation_matches()
    {
        const int h = 1320851634;
        var c = Cookie(Now.AddMinutes(25), val: FrameworkIssuer.IsolateApps(_val, h), dec: FrameworkIssuer.IsolateApps(_dec, h));
        Assert.Equal(TicketStatus.Valid, Reader(h).Read(c, Now).Status);
        Assert.Equal(TicketStatus.Invalid, Reader().Read(c, Now).Status);
        Assert.Equal(FrameworkIssuer.IsolateApps(_val, -5), FormsTicketReader.ApplyIsolateApps(_val, -5));
    }

    [Fact] public void P3_lowercase_hex_still_valid()
        => Assert.Equal(TicketStatus.Valid, Reader().Read(Cookie(Now.AddMinutes(25)).ToLowerInvariant(), Now).Status);

    [Fact] public void P4_every_single_nibble_flip_is_rejected()
    {
        var c = Cookie(Now.AddMinutes(25)); var reader = Reader(); var bad = new List<int>();
        for (int i = 0; i < c.Length; i++)
        {
            var ch = c[i] == 'F' ? 'E' : (char)(c[i] == '9' ? 'A' : c[i] + 1);
            var t = c[..i] + ch + c[(i + 1)..];
            if (reader.Read(t, Now).Status != TicketStatus.Invalid) bad.Add(i);
        }
        Assert.Empty(bad);
    }

    [Fact] public void P5_truncated_extended_unmacd_or_mac_only_are_rejected()
    {
        var c = Cookie(Now.AddMinutes(25)); var reader = Reader();
        var blob = FrameworkIssuer.Serialize("alumna@example.com", Now, Now.AddMinutes(25));
        var macOnly = Convert.ToHexString(blob.Concat(FrameworkIssuer.Hmac(_val, blob)).ToArray());
        foreach (var t in new[] { c[..^2], c + "00", c[..^40], c[40..], macOnly, "00", new string('0', 200), c + c })
            Assert.Equal(TicketStatus.Invalid, reader.Read(t, Now).Status);
    }

    [Fact] public void P6_other_validation_or_decryption_key_or_bad_inner_mac_rejected()
    {
        var reader = Reader();
        Assert.Equal(TicketStatus.Invalid, reader.Read(Cookie(Now.AddMinutes(25), dec: RandomNumberGenerator.GetBytes(24)), Now).Status);
        Assert.Equal(TicketStatus.Invalid, reader.Read(Cookie(Now.AddMinutes(25), val: RandomNumberGenerator.GetBytes(64)), Now).Status);
        Assert.Equal(TicketStatus.Invalid, reader.Read(Cookie(Now.AddMinutes(25), innerOk: false), Now).Status);
    }

    [Fact] public void P7_expiry_boundaries()
    {
        var reader = Reader();
        Assert.Equal(TicketStatus.Expired, reader.Read(Cookie(Now), Now).Status);
        Assert.Equal(TicketStatus.Expired, reader.Read(Cookie(Now.AddSeconds(-1)), Now).Status);
        Assert.Equal(TicketStatus.Valid, reader.Read(Cookie(Now.AddSeconds(1)), Now).Status);
        var t = new LegacyFormsAuthenticationTicketEncryptor(_dec, _val, ShaVersion.Sha1).DecryptCookie(Cookie(Now.AddSeconds(1)));
        Assert.Equal(DateTimeKind.Utc, t.Expiration.Kind);
        Assert.Equal(Now.AddSeconds(1), t.Expiration);
    }

    [Fact] public void P8_empty_name_or_trailing_bytes_rejected()
    {
        var reader = Reader();
        Assert.Equal(TicketStatus.Invalid, reader.Read(Cookie(Now.AddMinutes(25), name: ""), Now).Status);
        Assert.Equal(TicketStatus.Invalid, reader.Read(Cookie(Now.AddMinutes(25), trailing: new byte[] { 0 }), Now).Status);
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("AABB,IsolateApps", "AABB")]
    [InlineData("AABB", "AABB,IsolateApps")]
    [InlineData("AAB", "AABB")]
    public void P9_bad_keys_fail_at_construction_without_echoing_key(string v, string d)
    {
        var ex = Assert.ThrowsAny<Exception>(() => new FormsTicketReader(new LegacyAuthOptions { ValidationKey = v, DecryptionKey = d }));
        Assert.DoesNotContain("AAB", ex.ToString());
    }

    [Fact] public void P10_wrong_aes_key_length_is_accepted_at_startup_but_fails_closed()
    {
        var reader = new FormsTicketReader(new LegacyAuthOptions { ValidationKey = Convert.ToHexString(_val), DecryptionKey = "AABBCCDDEE" });
        Assert.Equal(TicketStatus.Invalid, reader.Read(Cookie(Now.AddMinutes(25)), Now).Status);
    }
}

public sealed class CapturedLogs : ILoggerProvider
{
    public readonly ConcurrentQueue<string> Lines = new();
    public ILogger CreateLogger(string category) => new L(this, category);
    public void Dispose() { }
    sealed class L(CapturedLogs p, string c) : ILogger
    {
        public IDisposable? BeginScope<T>(T s) where T : notnull => null;
        public bool IsEnabled(LogLevel l) => true;
        public void Log<T>(LogLevel l, EventId id, T s, Exception? e, Func<T, Exception?, string> f) => p.Lines.Enqueue($"{c}|{l}|{f(s, e)}|{e}");
    }
}

public class VerifierEndpointProbes
{
    sealed class App(string val, string dec, CapturedLogs logs, string env) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder b)
        {
            b.UseEnvironment(env);
            b.UseSetting("LegacyAuth:ValidationKey", val);
            b.UseSetting("LegacyAuth:DecryptionKey", dec);
            b.ConfigureLogging(l => l.AddProvider(logs));
        }
    }

    [Fact] public async Task E1_logs_never_contain_cookie_name_or_keys_and_headers_hold()
    {
        var val = RandomNumberGenerator.GetBytes(64); var dec = RandomNumberGenerator.GetBytes(24);
        var logs = new CapturedLogs();
        using var app = new App(Convert.ToHexString(val), Convert.ToHexString(dec), logs, "Production");
        var client = app.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var now = DateTime.UtcNow;
        var good = Convert.ToHexString(FrameworkIssuer.Protect(FrameworkIssuer.Serialize("persona.privada@example.com", now.AddMinutes(-1), now.AddMinutes(20)), val, dec));
        var bad = good[..^2] + (good[^1] == '0' ? "11" : "00");
        var expired = Convert.ToHexString(FrameworkIssuer.Protect(FrameworkIssuer.Serialize("persona.privada@example.com", now.AddMinutes(-30), now.AddMinutes(-1)), val, dec));
        var codes = new List<string>();
        foreach (var (c, method) in new[] { (good, "GET"), (bad, "GET"), (expired, "GET"), (good, "POST"), (good, "HEAD") })
        {
            var req = new HttpRequestMessage(new HttpMethod(method), "/autogestion/core-prueba");
            req.Headers.Add("Cookie", $"ASP.NET_SessionId=abc; .ASPXAUTH={c}");
            var res = await client.SendAsync(req);
            var body = await res.Content.ReadAsStringAsync();
            codes.Add($"{method}:{(int)res.StatusCode}:{res.Headers.Location}:{res.Headers.CacheControl}:{string.Join(",", res.Headers.Vary)}:{res.Headers.Contains("Set-Cookie")}:{body.Contains("Hola")}");
        }
        foreach (var p in new[] { "/autogestion/core-prueba/", "/AUTOGESTION/CORE-PRUEBA" })
        {
            var req = new HttpRequestMessage(HttpMethod.Get, p); req.Headers.Add("Cookie", $".ASPXAUTH={good}");
            var res = await client.SendAsync(req);
            codes.Add($"{p}:{(int)res.StatusCode}:{res.Headers.CacheControl}");
        }
        var all = string.Join("\n", logs.Lines);
        Assert.DoesNotContain("persona.privada", all);
        Assert.DoesNotContain(good[..32], all);
        Assert.DoesNotContain(expired[..32], all);
        Assert.DoesNotContain(Convert.ToHexString(val)[..32], all);
        Assert.DoesNotContain(Convert.ToHexString(dec)[..32], all);
        Assert.StartsWith("GET:200:", codes[0]);
        Assert.StartsWith("GET:302:/modulos/publico/index.aspx?from=https%3A%2F%2Fsaberes.com.ar%2Fautogestion%2Fcore-prueba", codes[1]);
        Assert.StartsWith("GET:302:", codes[2]);
        Assert.EndsWith(":False", codes[3]);
    }

    [Fact] public void E2_startup_fails_closed_without_keys()
    {
        using var app = new App("", "", new CapturedLogs(), "Production");
        Assert.ThrowsAny<Exception>(() => app.CreateClient());
    }
}
