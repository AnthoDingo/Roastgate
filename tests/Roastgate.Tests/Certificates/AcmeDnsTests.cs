using Roastgate.Core.Certificates;
using Roastgate.Core.Certificates.Acme.Dns;
using Roastgate.Core.Settings;

namespace Roastgate.Tests.Certificates;

public sealed class AcmeDnsTests
{
    private static readonly AppSettings Settings = new() { AcmeWebroot = Path.GetTempPath() };

    [Fact]
    public void Zone_candidates_go_from_the_name_up_to_the_registered_domain()
    {
        Assert.Equal(
            ["_acme-challenge.a.example.fr", "a.example.fr", "example.fr"],
            DnsZones.Candidates("_acme-challenge.a.example.fr")
        );
        Assert.Equal("_acme-challenge.a", DnsZones.Relative("_acme-challenge.a.example.fr", "example.fr"));
        Assert.Equal(string.Empty, DnsZones.Relative("example.fr", "example.fr"));
    }

    [Fact]
    public void A_wildcard_certificate_is_named_without_the_star()
    {
        Assert.Equal("wildcard.example.fr", CertificateService.DefaultName("*.Example.fr"));
        Assert.Equal("example.fr", CertificateService.DefaultName("example.fr"));
    }

    [Fact]
    public void Wildcards_are_accepted_only_with_a_dns_provider()
    {
        IssueRequest request = new(["*.example.fr", "example.fr"], null, null, false, false);

        Assert.Contains("DNS", CertificateService.ValidateIssue(request, Settings));
        Assert.Null(CertificateService.ValidateIssue(request, Settings, wildcards: true));
    }

    [Fact]
    public void Only_a_leading_star_is_a_wildcard()
    {
        IssueRequest request = new(["a.*.example.fr"], null, null, false, false);

        Assert.NotNull(CertificateService.ValidateIssue(request, Settings, wildcards: true));
    }
}
