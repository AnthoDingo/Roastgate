namespace Roastgate.Core.Certificates.Acme;

internal sealed class AcmeDirectoryDocument
{
    public string? NewNonce { get; set; }

    public string? NewAccount { get; set; }

    public string? NewOrder { get; set; }
}
