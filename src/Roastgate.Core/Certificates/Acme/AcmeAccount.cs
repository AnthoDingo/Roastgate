namespace Roastgate.Core.Certificates.Acme;

/// <summary>An ACME account, one per directory (production, staging), stored in the data volume.</summary>
public sealed record AcmeAccount(string DirectoryUrl, string AccountUrl, string PrivateKeyPem);
