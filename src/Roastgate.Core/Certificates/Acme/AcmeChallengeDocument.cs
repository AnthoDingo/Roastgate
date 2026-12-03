namespace Roastgate.Core.Certificates.Acme;

internal sealed class AcmeChallengeDocument
{
    public string? Type { get; set; }

    public string? Url { get; set; }

    public string? Token { get; set; }

    public string? Status { get; set; }

    public AcmeProblemDocument? Error { get; set; }
}
