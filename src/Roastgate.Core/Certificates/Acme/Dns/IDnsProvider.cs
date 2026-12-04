namespace Roastgate.Core.Certificates.Acme.Dns;

/// <summary>Creates and removes the TXT records of the ACME DNS-01 challenge through a DNS provider's API.</summary>
public interface IDnsProvider
{
    string Name { get; }

    /// <summary>Adds a TXT record (other values on the same name are kept). Returns what <see cref="DeleteTxtAsync"/> needs.</summary>
    Task<string> CreateTxtAsync(string recordName, string value, CancellationToken cancellationToken);

    Task DeleteTxtAsync(string recordName, string value, string handle, CancellationToken cancellationToken);
}
