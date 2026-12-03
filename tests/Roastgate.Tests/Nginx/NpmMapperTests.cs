using Roastgate.Core.Nginx.Generation;
using Roastgate.Core.Nginx.Npm;
using Roastgate.Core.Nginx.Parsing;

namespace Roastgate.Tests.Nginx;

public sealed class NpmMapperTests
{
    private static readonly NpmProxyHost Host = new()
    {
        Id = 3,
        DomainNames = ["app.example.com", "www.example.com"],
        ForwardScheme = "http",
        ForwardHost = "10.0.0.5",
        ForwardPort = 8080,
        CertificateId = 7,
        CertificateProvider = "letsencrypt",
        CertificateDomains = ["app.example.com"],
        SslForced = true,
        AllowWebsocketUpgrade = true,
        Http2Support = true,
        BlockExploits = true,
        Locations = "[]",
    };

    private static SiteImportResult Map(NpmProxyHost host)
    {
        return NpmMapper.Map(host, new SiteSpec(), "/etc/letsencrypt");
    }

    [Fact]
    public void A_tls_proxy_host_becomes_a_reverse_proxy()
    {
        SiteImportResult result = Map(Host);

        Assert.True(result.Succeeded);
        SiteSpec spec = result.Spec!;
        Assert.Equal(["app.example.com", "www.example.com"], spec.ServerNames);
        Assert.Equal("http://10.0.0.5:8080", spec.Upstream);
        Assert.True(spec.EnableTls);
        Assert.True(spec.ForceHttps);
        Assert.Equal("/etc/letsencrypt/live/app.example.com/fullchain.pem", spec.CertificatePath);
        Assert.Equal("/etc/letsencrypt/live/app.example.com/privkey.pem", spec.CertificateKeyPath);
    }

    [Fact]
    public void The_certificate_name_comes_from_its_first_domain()
    {
        Assert.Equal("wildcard.example.com", NpmMapper.CertificateName(Host with { CertificateDomains = ["*.Example.com"] }));
        Assert.Equal("npm-7", NpmMapper.CertificateName(Host with { CertificateDomains = [] }));
    }

    [Fact]
    public void The_renewal_file_keeps_the_account_and_uses_the_roastgate_webroot()
    {
        const string source = """
            version = 2.11.0
            archive_dir = /etc/letsencrypt/archive/npm-7
            [renewalparams]
            account = abc123
            authenticator = webroot
            webroot_path = /data/letsencrypt-acme-challenge,
            server = https://acme-v02.api.letsencrypt.org/directory
            key_type = ecdsa
            [[webroot_map]]
            app.example.com = /data/letsencrypt-acme-challenge
            """;

        string conf = NpmCertificateImporter.RenewalConf(
            "app.example.com", "/etc/letsencrypt", "/var/www/certbot", ["app.example.com"], source
        );

        Assert.Contains("archive_dir = /etc/letsencrypt/archive/app.example.com\n", conf);
        Assert.Contains("fullchain = /etc/letsencrypt/live/app.example.com/fullchain.pem\n", conf);
        Assert.Contains("account = abc123\n", conf);
        Assert.Contains("key_type = ecdsa\n", conf);
        Assert.Contains("app.example.com = /var/www/certbot\n", conf);
        Assert.DoesNotContain("/data/letsencrypt-acme-challenge", conf);
    }

    [Fact]
    public void An_access_list_or_custom_locations_block_the_import()
    {
        Assert.False(Map(Host with { AccessListId = 1 }).Succeeded);
        Assert.False(Map(Host with { Locations = """[{"path":"/api"}]""" }).Succeeded);
    }

    [Fact]
    public void The_file_name_comes_from_the_first_domain()
    {
        Assert.Equal("app.example.com.conf", NpmMapper.FileName(Host));
        Assert.Equal("wildcard.example.com.conf", NpmMapper.FileName(Host with { DomainNames = ["*.example.com"] }));
        Assert.Equal("npm-3.conf", NpmMapper.FileName(Host with { DomainNames = [] }));
    }
}
