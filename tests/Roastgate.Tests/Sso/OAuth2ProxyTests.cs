using System.Diagnostics;
using Roastgate.Core;
using Roastgate.Core.Data.Interfaces;
using Roastgate.Core.Nginx;
using Roastgate.Core.Nginx.Generation;
using Roastgate.Core.Sso;
using Roastgate.Tests.Support;

namespace Roastgate.Tests.Sso;

public sealed class OAuth2ProxyTests
{
    private const string ClientSecret = "client-secret-123";
    private const string CookieSecret = "0123456789abcdef0123456789abcdef";

    private static SiteSpec Spec()
    {
        return new SiteSpec
        {
            ServerNames = ["app.example.com"],
            Upstream = "http://127.0.0.1:3000",
            Sso = new SsoOptions
            {
                Provider = SsoProvider.Authentik,
                Managed = true,
                Url = "http://127.0.0.1:23456",
                IssuerUrl = "https://auth.example.com/application/o/app/",
                ClientId = "client-1",
            },
        };
    }

    private static Task<ConfigResult> SaveAsync(NginxTestbed nginx, SiteSpec spec, OAuth2ProxySecrets? secrets)
    {
        return nginx.Database.Get<ISiteWizardService>()
            .SaveAsync(ConfigArea.ReverseProxies, "app", spec, reload: false, "admin", secrets);
    }

    [Fact]
    public async Task Secrets_are_encrypted_kept_when_left_empty_and_never_in_the_nginx_file()
    {
        await using NginxTestbed nginx = await NginxTestbed.CreateAsync();

        Assert.True((await SaveAsync(nginx, Spec(), new OAuth2ProxySecrets(ClientSecret, CookieSecret))).Succeeded);
        Assert.True((await SaveAsync(nginx, Spec(), new OAuth2ProxySecrets("", ""))).Succeeded);

        string file = await File.ReadAllTextAsync(Path.Combine(nginx.ConfD, "app.conf"));
        string raw = (await nginx.Database.Get<ISettingsStore>().GetAsync("sso.secrets"))!;

        foreach (string secret in new[] { ClientSecret, CookieSecret })
        {
            Assert.DoesNotContain(secret, file);
            Assert.DoesNotContain(secret, raw);
        }

        OAuth2ProxyInstance instance = Assert.Single(await nginx.Database.Get<OAuth2ProxyManager>().ListAsync());

        Assert.Equal("ReverseProxies/app.conf", instance.Site);
        Assert.Equal(new OAuth2ProxySecrets(ClientSecret, CookieSecret), instance.Secrets);
    }

    [Fact]
    public async Task The_client_secret_is_required_and_the_cookie_secret_generated()
    {
        await using NginxTestbed nginx = await NginxTestbed.CreateAsync();

        Assert.False((await SaveAsync(nginx, Spec(), null)).Succeeded);
        Assert.False((await SaveAsync(nginx, Spec(), new OAuth2ProxySecrets(ClientSecret, "too short"))).Succeeded);
        Assert.Empty(await nginx.Database.Get<OAuth2ProxyManager>().ListAsync());

        Assert.True((await SaveAsync(nginx, Spec(), new OAuth2ProxySecrets(ClientSecret, ""))).Succeeded);

        OAuth2ProxyInstance instance = Assert.Single(await nginx.Database.Get<OAuth2ProxyManager>().ListAsync());

        Assert.True(OAuth2ProxySecrets.IsValidCookieSecret(instance.Secrets!.CookieSecret));
    }

    [Fact]
    public async Task A_change_that_nginx_refuses_keeps_the_previous_secrets()
    {
        await using NginxTestbed nginx = await NginxTestbed.CreateAsync();
        OAuth2ProxySecrets previous = new(ClientSecret, CookieSecret);

        await SaveAsync(nginx, Spec(), previous);

        SiteSpec broken = Spec() with { ExtraServerDirectives = NginxTestbed.BrokenDirective + ";" };

        Assert.False((await SaveAsync(nginx, broken, new OAuth2ProxySecrets("other", ""))).Succeeded);
        Assert.Equal(previous,
            await nginx.Database.Get<OAuth2ProxySecretStore>().GetAsync(ConfigArea.ReverseProxies, "app.conf"));
    }

    [Fact]
    public async Task Only_enabled_sites_whose_proxy_is_managed_get_a_process_and_changes_are_signalled()
    {
        await using NginxTestbed nginx = await NginxTestbed.CreateAsync();
        OAuth2ProxyManager manager = nginx.Database.Get<OAuth2ProxyManager>();
        int changes = 0;
        nginx.Store.Changed += () => changes++;

        await SaveAsync(nginx, Spec(), new OAuth2ProxySecrets(ClientSecret, ""));
        await nginx.Store.SetEnabledAsync(ConfigArea.ReverseProxies, "app", false, false, "admin");

        Assert.Equal(2, changes);
        Assert.Empty(await manager.ListAsync());

        await nginx.Store.SetEnabledAsync(ConfigArea.ReverseProxies, "app", true, false, "admin");
        Assert.Single(await manager.ListAsync());

        // A file from before Roastgate ran oauth2-proxy keeps using the user's own.
        await SaveAsync(nginx, Spec() with { Sso = Spec().Sso! with { Managed = false } }, null);
        Assert.Empty(await manager.ListAsync());
    }

    [Fact]
    public async Task A_new_address_is_a_loopback_port()
    {
        await using NginxTestbed nginx = await NginxTestbed.CreateAsync();

        Uri address = new(await nginx.Database.Get<OAuth2ProxyManager>().NewAddressAsync());

        Assert.Equal("127.0.0.1", address.Host);
        Assert.InRange(address.Port, 20000, 29999);
    }

    [Fact]
    public void Only_listening_ports_are_taken()
    {
        string[] lines =
        [
            "  sl  local_address rem_address   st tx_queue rx_queue",
            "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000",
            "   1: 0100007F:5000 0100007F:1F90 01 00000000:00000000",
            "   2: 00000000000000000000000001000000:4E20 00000000000000000000000000000000:0000 0A 0:0",
        ];

        Assert.Equal([8080, 20000], OAuth2ProxyManager.ParseListeningPorts(lines));
    }

    [Theory]
    [InlineData("0123456789abcdef", true)]
    [InlineData("tooshort", false)]
    [InlineData("", false)]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", true)]
    [InlineData("+/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", false)]
    public void Cookie_secrets_follow_the_rule_of_oauth2_proxy(string secret, bool valid)
    {
        Assert.Equal(valid, OAuth2ProxySecrets.IsValidCookieSecret(secret));
    }

    [Theory]
    [InlineData(HostExecMode.Direct, "setpriv")]
    [InlineData(HostExecMode.Nsenter, "nsenter")]
    public void Secrets_travel_in_the_environment_only(HostExecMode mode, string program)
    {
        ProcessStartInfo startInfo = OAuth2ProxyLauncher.BuildStartInfo(
            mode, ["--provider=oidc"], new OAuth2ProxySecrets(ClientSecret, CookieSecret));

        Assert.Equal(program, startInfo.FileName);
        Assert.Equal("--provider=oidc", startInfo.ArgumentList[^1]);
        Assert.DoesNotContain(startInfo.ArgumentList, argument => argument.Contains(ClientSecret));
        Assert.DoesNotContain(startInfo.ArgumentList, argument => argument.Contains(CookieSecret));
        Assert.Equal(ClientSecret, startInfo.Environment["OAUTH2_PROXY_CLIENT_SECRET"]);
    }
}
