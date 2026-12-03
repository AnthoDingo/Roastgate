namespace Roastgate.Core.Certificates.Acme;

/// <summary>An ACME order. URLs are kept as the server gave them: they go into the signed header of each request.</summary>
public sealed record AcmeOrder(
    string Url,
    string Status,
    IReadOnlyList<string> Authorizations,
    string Finalize,
    string? Certificate,
    string? Error
);
