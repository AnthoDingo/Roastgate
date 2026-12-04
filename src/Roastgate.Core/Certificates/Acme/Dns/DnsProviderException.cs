namespace Roastgate.Core.Certificates.Acme.Dns;

/// <param name="ZoneNotFound">The account does not hold the name: another configured provider may.</param>
public sealed class DnsProviderException(string message, bool zoneNotFound = false) : Exception(message)
{
    public bool ZoneNotFound { get; } = zoneNotFound;
}
