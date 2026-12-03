namespace Roastgate.Core.Certificates.Acme;

public sealed record AcmeChallenge(string Type, string Url, string Token, string Status, string? Error);
