using System.Text.Encodings.Web;
using Saberes.Autogestion;

const string Route = "/autogestion/core-prueba";
const string AuthCookie = ".ASPXAUTH";

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton(sp => new FormsTicketReader(
    sp.GetRequiredService<IConfiguration>().GetSection("LegacyAuth").Get<LegacyAuthOptions>() ?? new LegacyAuthOptions()));

var app = builder.Build();

// Fail at startup, not on the first request, when the keys are missing or malformed.
app.Services.GetRequiredService<FormsTicketReader>();

var publicUrl = app.Configuration["PublicUrl"]?.TrimEnd('/')
    ?? throw new InvalidOperationException("PublicUrl is required.");
// The CRM login honors "from" only as an absolute URL on its own root domain.
var loginUrl = "/modulos/publico/index.aspx?from=" + Uri.EscapeDataString(publicUrl + Route);

app.MapGet(Route, (HttpContext context, FormsTicketReader reader, ILogger<Program> log) =>
{
    context.Response.Headers.CacheControl = "no-store, private";
    context.Response.Headers.Vary = "Cookie";

    var result = reader.Read(context.Request.Cookies[AuthCookie], DateTime.UtcNow);
    // Outcome only: never the cookie, the keys or the user name.
    log.LogInformation("core-prueba ticket {Status} {FailureType}", result.Status, result.FailureType);

    if (result.Status != TicketStatus.Valid) return Results.Redirect(loginUrl);

    var name = HtmlEncoder.Default.Encode(result.UserName!);
    return Results.Content(
        $"<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><title>Saberes core</title></head>" +
        $"<body><p>Hola, {name}</p></body></html>",
        "text/html; charset=utf-8");
});

app.Run();

public partial class Program;
