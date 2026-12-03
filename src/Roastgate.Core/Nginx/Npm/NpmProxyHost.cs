namespace Roastgate.Core.Nginx.Npm;

/// <summary>A row of Nginx Proxy Manager's <c>proxy_host</c> table, with the provider of its certificate.</summary>
public sealed record NpmProxyHost
{
    public long Id { get; init; }

    public IReadOnlyList<string> DomainNames { get; init; } = [];

    public string ForwardScheme { get; init; } = "http";

    public string ForwardHost { get; init; } = string.Empty;

    public int ForwardPort { get; init; }

    /// <summary>0 when the host has no access list.</summary>
    public long AccessListId { get; init; }

    /// <summary>0 when the host has no certificate.</summary>
    public long CertificateId { get; init; }

    /// <summary><c>letsencrypt</c> or <c>other</c> (uploaded), null when the certificate row is missing.</summary>
    public string? CertificateProvider { get; init; }

    /// <summary>The domains of the certificate, as NPM lists them.</summary>
    public IReadOnlyList<string> CertificateDomains { get; init; } = [];

    public bool SslForced { get; init; }

    public bool CachingEnabled { get; init; }

    public bool BlockExploits { get; init; }

    public string? AdvancedConfig { get; init; }

    public bool AllowWebsocketUpgrade { get; init; }

    public bool Http2Support { get; init; }

    public bool Enabled { get; init; } = true;

    /// <summary>The custom locations, as the JSON array NPM stores.</summary>
    public string? Locations { get; init; }

    public bool HstsEnabled { get; init; }

    public bool HstsSubdomains { get; init; }

    public string Upstream => $"{ForwardScheme}://{ForwardHost}:{ForwardPort}";
}
