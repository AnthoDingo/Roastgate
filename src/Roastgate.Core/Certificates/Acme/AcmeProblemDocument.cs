namespace Roastgate.Core.Certificates.Acme;

internal sealed class AcmeProblemDocument
{
    public string? Type { get; set; }

    public string? Detail { get; set; }

    public AcmeIdentifierDocument? Identifier { get; set; }

    public List<AcmeProblemDocument>? Subproblems { get; set; }

    /// <summary>The detail, followed by the subproblems (one per domain) when there are some.</summary>
    public string Describe()
    {
        string description = string.IsNullOrWhiteSpace(Detail) ? Type ?? "unknown error" : Detail.Trim();

        if (Subproblems is { Count: > 0 })
        {
            IEnumerable<string> details = Subproblems.Select((AcmeProblemDocument problem) =>
                problem.Identifier?.Value is { } domain ? $"{domain}: {problem.Describe()}" : problem.Describe()
            );

            description += " (" + string.Join("; ", details) + ")";
        }

        return description;
    }
}
