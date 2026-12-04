namespace Roastgate.Core.Certificates.Acme.Dns;

/// <param name="Key">Where the value is stored.</param>
/// <param name="Secret">Stored encrypted, never sent back to the browser.</param>
public sealed record DnsProviderField(string Key, string Label, bool Secret, string? Default = null, string? Help = null);
