using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Saberes.Autogestion.Tests;

public class CorePruebaEndpointTests : IClassFixture<CorePruebaEndpointTests.App>
{
    private const string Route = "/autogestion/core-prueba";
    private const string ExpectedLogin =
        "/modulos/publico/index.aspx?from=https%3A%2F%2Fsaberes.com.ar%2Fautogestion%2Fcore-prueba";

    public sealed class App : WebApplicationFactory<Program>
    {
        public TestKeys Keys { get; } = new();

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseSetting("LegacyAuth:ValidationKey", Keys.ValidationKeyHex);
            builder.UseSetting("LegacyAuth:DecryptionKey", Keys.DecryptionKeyHex);
        }
    }

    private readonly App _app;

    public CorePruebaEndpointTests(App app) => _app = app;

    private HttpClient Client() => _app.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private static HttpRequestMessage Get(string? cookie)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, Route);
        if (cookie is not null) request.Headers.Add("Cookie", $".ASPXAUTH={cookie}");
        return request;
    }

    private static void AssertNotCacheable(HttpResponseMessage response)
    {
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.True(response.Headers.CacheControl?.Private);
        Assert.Contains("Cookie", response.Headers.Vary);
    }

    [Fact]
    public async Task Valid_cookie_greets_the_user_without_caching_or_setting_cookies()
    {
        var now = DateTime.UtcNow;
        var cookie = _app.Keys.Issue("alumna@example.com", now.AddMinutes(-1), now.AddMinutes(29));

        var response = await Client().SendAsync(Get(cookie));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("Hola, alumna@example.com", await response.Content.ReadAsStringAsync());
        AssertNotCacheable(response);
        Assert.False(response.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task User_name_is_html_encoded()
    {
        var now = DateTime.UtcNow;
        var cookie = _app.Keys.Issue("<script>x</script>", now.AddMinutes(-1), now.AddMinutes(29));

        var body = await (await Client().SendAsync(Get(cookie))).Content.ReadAsStringAsync();

        Assert.DoesNotContain("<script>", body);
        Assert.Contains("&lt;script&gt;", body);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("ABCDEF0123")]
    public async Task Missing_or_invalid_cookie_redirects_to_the_CRM_login(string? cookie)
    {
        var response = await Client().SendAsync(Get(cookie));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(ExpectedLogin, response.Headers.Location?.OriginalString);
        AssertNotCacheable(response);
        Assert.False(response.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task Expired_cookie_redirects_to_the_CRM_login()
    {
        var now = DateTime.UtcNow;
        var cookie = _app.Keys.Issue("alumna@example.com", now.AddMinutes(-40), now.AddMinutes(-10));

        var response = await Client().SendAsync(Get(cookie));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(ExpectedLogin, response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Other_paths_are_not_served()
    {
        var response = await Client().GetAsync("/autogestion");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }
}
