using System.Net;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using Roastgate.Core.Updates;
using Roastgate.Tests.Support;

namespace Roastgate.Tests.Updates;

public sealed class UpdateCheckerTests
{
    private readonly FakeTimeProvider _time = new(DateTimeOffset.UtcNow);

    private static HttpResponseMessage Tags(params string[] names)
    {
        string json = "[" + string.Join(",", names.Select(name => $$"""{"name":"{{name}}","zipball_url":""}""")) + "]";

        return ScriptedHttpHandler.Ok(Encoding.UTF8.GetBytes(json));
    }

    [Theory]
    [InlineData("1.2.1", "1.3.0", true)]
    [InlineData("1.9.0", "1.10.0", true)]
    [InlineData("1.3.0", "1.3.0", false)]
    [InlineData("1.3.0-4-gabc1234", "1.3.0", false)]
    [InlineData("1.2.1-4-gabc1234", "1.3.0", true)]
    [InlineData("dev", "1.3.0", null)]
    [InlineData("7e155a3", "1.3.0", null)]
    public void Compares_this_build_with_the_latest_tag(string current, string latest, bool? expected)
    {
        Assert.Equal(expected, UpdateChecker.Compare(current, Version.Parse(latest)).UpdateAvailable);
    }

    [Fact]
    public async Task Takes_the_highest_version_and_remembers_it_for_a_while()
    {
        ScriptedHttpHandler http = new(_ => Tags("v1.9.0", "v1.10.0", "v2.0.0-beta", "nightly", "v0.4.1"));
        UpdateChecker checker = new(new HttpClient(http), _time);

        Assert.Equal("1.10.0", (await checker.CheckAsync()).Latest);

        await checker.CheckAsync();
        Assert.Single(http.Requests);

        await checker.CheckAsync(refresh: true);
        Assert.Equal(2, http.Requests.Count);

        _time.Advance(TimeSpan.FromHours(7));
        await checker.CheckAsync();
        Assert.Equal(3, http.Requests.Count);
    }

    [Fact]
    public async Task A_refusal_from_github_is_reported_as_unknown_and_not_remembered()
    {
        HttpStatusCode status = HttpStatusCode.Forbidden;
        ScriptedHttpHandler http = new(_ => status == HttpStatusCode.OK ? Tags("v1.0.0") : new HttpResponseMessage(status));
        UpdateChecker checker = new(new HttpClient(http), _time);

        UpdateStatus refused = await checker.CheckAsync();

        Assert.Null(refused.Latest);
        Assert.Null(refused.UpdateAvailable);

        status = HttpStatusCode.OK;
        Assert.Equal("1.0.0", (await checker.CheckAsync()).Latest);
    }
}
