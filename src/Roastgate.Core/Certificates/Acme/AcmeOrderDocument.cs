namespace Roastgate.Core.Certificates.Acme;

internal sealed class AcmeOrderDocument
{
    public string? Status { get; set; }

    public List<string>? Authorizations { get; set; }

    public string? Finalize { get; set; }

    public string? Certificate { get; set; }

    public AcmeProblemDocument? Error { get; set; }
}
