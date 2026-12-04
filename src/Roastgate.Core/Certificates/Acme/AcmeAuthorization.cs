namespace Roastgate.Core.Certificates.Acme;

public sealed record AcmeAuthorization(
    string Url,
    string Domain,
    string Status,
    IReadOnlyList<AcmeChallenge> Challenges,
    string? Error,
    bool Wildcard = false
)
{
    /// <summary>The error of the failed challenge (for example "Connection refused"), clearer than the authorization's.</summary>
    public string? FailureDetail => Challenges
        .Select((AcmeChallenge challenge) => challenge.Error)
        .FirstOrDefault((string? error) => error is not null) ?? Error;
}
