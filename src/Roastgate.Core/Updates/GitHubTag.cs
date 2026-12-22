namespace Roastgate.Core.Updates;

/// <summary>The part of GitHub's tag list that <see cref="UpdateChecker"/> reads.</summary>
internal sealed record GitHubTag(string Name);
