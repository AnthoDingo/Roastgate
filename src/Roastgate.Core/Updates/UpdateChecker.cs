using System.Net.Http.Json;
using System.Text.Json;

namespace Roastgate.Core.Updates;

/// <summary>
/// Compares this build with the version tags published on GitHub. It only looks: installing is up to the administrator.
/// </summary>
public sealed class UpdateChecker(HttpClient http, TimeProvider timeProvider)
{
    public const string RepositoryUrl = "https://github.com/AnthoDingo/Roastgate";
    private const string TagsUrl = "https://api.github.com/repos/AnthoDingo/Roastgate/tags?per_page=100";

    // GitHub allows 60 anonymous requests an hour for each address.
    private static readonly TimeSpan CacheLifetime = TimeSpan.FromHours(6);

    private Version? _latest;
    private DateTimeOffset _checkedAt = DateTimeOffset.MinValue;

    /// <param name="refresh">Ask GitHub again even when the last answer is recent.</param>
    public async Task<UpdateStatus> CheckAsync(bool refresh = false, CancellationToken cancellationToken = default)
    {
        if (refresh || _latest is null || timeProvider.GetUtcNow() - _checkedAt > CacheLifetime)
        {
            try
            {
                _latest = await FetchLatestAsync(cancellationToken);
                _checkedAt = timeProvider.GetUtcNow();
            }
            catch (Exception exception) when (
                exception is HttpRequestException or JsonException ||
                (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                // Offline, rate limited or too slow: not knowing is an answer too.
                return new UpdateStatus(AppInfo.Version, null, null);
            }
        }

        return Compare(AppInfo.Version, _latest);
    }

    internal static UpdateStatus Compare(string current, Version? latest)
    {
        // "1.2.1-3-gabc1234" is 3 commits after 1.2.1, so it already has everything 1.2.1 has.
        Version? running = ParseTag(current.Split('-')[0]);

        return new UpdateStatus(
            current,
            latest?.ToString(),
            running is null || latest is null ? null : latest > running
        );
    }

    private async Task<Version?> FetchLatestAsync(CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = new(HttpMethod.Get, TagsUrl);

        // GitHub refuses requests without a user agent. The version is not sent.
        request.Headers.UserAgent.ParseAdd(AppInfo.AppName);

        using HttpResponseMessage response = await http.SendAsync(request, cancellationToken);

        response.EnsureSuccessStatusCode();

        List<GitHubTag> tags = await response.Content.ReadFromJsonAsync<List<GitHubTag>>(cancellationToken) ?? [];

        return tags.Select((GitHubTag tag) => ParseTag(tag.Name)).Max();
    }

    /// <summary>v1.2.3 or 1.2.3. Anything else, pre-releases included, is null.</summary>
    private static Version? ParseTag(string name)
    {
        return Version.TryParse(name.TrimStart('v'), out Version? version) ? version : null;
    }
}
