namespace Roastgate.Core.Certificates.Acme;

internal sealed class AcmeAuthorizationDocument
{
    public AcmeIdentifierDocument? Identifier { get; set; }

    public string? Status { get; set; }

    public List<AcmeChallengeDocument>? Challenges { get; set; }

    public AcmeProblemDocument? Error { get; set; }
}
