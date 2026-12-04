namespace Roastgate.Core.Certificates.Acme.Dns;

/// <summary>What each provider needs.</summary>
public static class DnsProviderFields
{
    public static IReadOnlyList<DnsProviderField> For(DnsProviderKind kind)
    {
        return kind switch
        {
            DnsProviderKind.Cloudflare =>
            [
                new DnsProviderField("ApiToken", "API token", true, Help: "A token with the Zone / DNS / Edit permission."),
            ],
            DnsProviderKind.Ovh =>
            [
                new DnsProviderField("Endpoint", "API endpoint", false, "https://eu.api.ovh.com/1.0"),
                new DnsProviderField("ApplicationKey", "Application key", true),
                new DnsProviderField("ApplicationSecret", "Application secret", true),
                new DnsProviderField(
                    "ConsumerKey",
                    "Consumer key",
                    true,
                    Help: "Allowed GET, POST and DELETE on /domain/zone/*."
                ),
            ],
            DnsProviderKind.Gandi =>
            [
                new DnsProviderField(
                    "Token",
                    "Personal access token",
                    true,
                    Help: "With the \"Manage domain name technical configurations\" permission."
                ),
            ],
            _ => [],
        };
    }
}
