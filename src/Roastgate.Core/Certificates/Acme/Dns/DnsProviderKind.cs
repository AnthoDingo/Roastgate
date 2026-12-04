namespace Roastgate.Core.Certificates.Acme.Dns;

/// <summary>The DNS providers the built-in ACME client can drive for wildcard certificates (DNS-01).</summary>
public enum DnsProviderKind
{
    Cloudflare,
    Ovh,
    Gandi,
}
