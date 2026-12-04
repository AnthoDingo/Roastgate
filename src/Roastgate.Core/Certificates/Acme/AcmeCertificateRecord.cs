namespace Roastgate.Core.Certificates.Acme;

/// <summary>What the built-in client needs to renew a certificate it issued.</summary>
public sealed record AcmeCertificateRecord(string Name, IReadOnlyList<string> Domains, bool Staging, string? Email);
