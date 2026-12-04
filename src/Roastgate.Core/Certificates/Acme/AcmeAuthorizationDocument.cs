namespace Roastgate.Core.Certificates.Acme;

internal sealed class AcmeAuthorizationDocument
{
    public AcmeIdentifierDocument? Identifier { get; set; }

    public string? Status { get; set; }

    /// <summary>True for the authorization of a *.name: only DNS-01 can validate it.</summary>
    public bool? Wildcard { get; set; }

    public List<AcmeChallengeDocument>? Challenges { get; set; }

    public AcmeProblemDocument? Error { get; set; }
}
