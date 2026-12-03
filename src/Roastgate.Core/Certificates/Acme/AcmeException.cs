namespace Roastgate.Core.Certificates.Acme;

/// <summary>An error returned by the ACME server (an application/problem+json document) or an unexpected answer.</summary>
public sealed class AcmeException(string message, string? problemType = null, int? statusCode = null) : Exception(message)
{
    /// <summary>For example urn:ietf:params:acme:error:rateLimited.</summary>
    public string? ProblemType { get; } = problemType;

    public int? StatusCode { get; } = statusCode;
}
