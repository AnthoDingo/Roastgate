namespace Roastgate.Core.Updates;

/// <param name="Latest">The highest published version, or null when GitHub could not be asked.</param>
/// <param name="UpdateAvailable">Null when it cannot be told: no answer, or a build without a version number.</param>
public sealed record UpdateStatus(string Current, string? Latest, bool? UpdateAvailable);
