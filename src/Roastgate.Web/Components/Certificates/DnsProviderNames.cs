using Roastgate.Core.Certificates.Acme.Dns;

namespace Roastgate.Web.Components.Certificates;

public static class DnsProviderNames
{
    public static string Of(DnsProviderKind kind)
    {
        return kind switch
        {
            DnsProviderKind.Cloudflare => "Cloudflare",
            DnsProviderKind.Ovh => "OVHcloud",
            DnsProviderKind.Gandi => "Gandi LiveDNS",
            _ => kind.ToString(),
        };
    }
}
