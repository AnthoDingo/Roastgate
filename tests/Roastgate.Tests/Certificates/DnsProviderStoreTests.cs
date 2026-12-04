using Roastgate.Core.Certificates.Acme.Dns;
using Roastgate.Core.Data.Interfaces;
using Roastgate.Tests.Support;

namespace Roastgate.Tests.Certificates;

public sealed class DnsProviderStoreTests
{
    private const string Token = "cf-secret-token-123";

    [Fact]
    public async Task Secrets_are_stored_encrypted_and_kept_when_left_empty()
    {
        await using TestDatabase database = await TestDatabase.CreateAsync();
        DnsProviderStore store = database.Get<DnsProviderStore>();

        Assert.Null(await store.SaveAsync(null, "Main", DnsProviderKind.Cloudflare, new Dictionary<string, string?> { ["ApiToken"] = Token }, "admin"));

        string raw = (await database.Get<ISettingsStore>().GetAsync("dns.providers"))!;
        Assert.DoesNotContain(Token, raw);

        DnsProviderEntry entry = Assert.Single(await store.ListAsync());
        Assert.Null(await store.SaveAsync(entry.Id, "Renamed", DnsProviderKind.Cloudflare, new Dictionary<string, string?> { ["ApiToken"] = "" }, "admin"));

        Assert.Single(await store.CreateProvidersAsync(new HttpClient()));
        Assert.Equal("Renamed", Assert.Single(await store.ListAsync()).Name);
    }

    [Fact]
    public async Task A_required_secret_is_asked_and_a_provider_can_be_deleted()
    {
        await using TestDatabase database = await TestDatabase.CreateAsync();
        DnsProviderStore store = database.Get<DnsProviderStore>();

        Assert.NotNull(await store.SaveAsync(null, "Gandi", DnsProviderKind.Gandi, new Dictionary<string, string?>(), "admin"));
        Assert.Null(await store.SaveAsync(null, "Gandi", DnsProviderKind.Gandi, new Dictionary<string, string?> { ["Token"] = "x" }, "admin"));

        Assert.True(await store.DeleteAsync(Assert.Single(await store.ListAsync()).Id, "admin"));
        Assert.Empty(await store.ListAsync());
    }
}
