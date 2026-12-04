namespace Roastgate.Core.Certificates.Acme.Dns;

/// <summary>A configured DNS provider as stored: plain settings, and the secrets encrypted with Data Protection.</summary>
public sealed record DnsProviderEntry
{
    public Guid Id { get; init; }

    public string Name { get; init; } = string.Empty;

    public DnsProviderKind Kind { get; init; }

    public Dictionary<string, string> Settings { get; init; } = [];

    /// <summary>The secret fields, as JSON, protected with Data Protection. Never shown.</summary>
    public string ProtectedSecrets { get; init; } = string.Empty;

    public DateTimeOffset UpdatedAt { get; init; }
}
