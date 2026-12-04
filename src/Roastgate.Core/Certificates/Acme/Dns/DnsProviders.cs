namespace Roastgate.Core.Certificates.Acme.Dns;

public static class DnsProviders
{
    public static IDnsProvider Create(DnsProviderKind kind, IReadOnlyDictionary<string, string> values, HttpClient http)
    {
        return kind switch
        {
            DnsProviderKind.Cloudflare => new CloudflareDnsProvider(http, values["ApiToken"]),
            DnsProviderKind.Ovh => new OvhDnsProvider(
                http,
                values["Endpoint"],
                values["ApplicationKey"],
                values["ApplicationSecret"],
                values["ConsumerKey"]
            ),
            DnsProviderKind.Gandi => new GandiDnsProvider(http, values["Token"]),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
    }
}
