using Roastgate.Core.Nginx.Parsing;

namespace Roastgate.Core.Nginx.Npm;

/// <param name="Host">The NPM proxy host.</param>
/// <param name="FileName">The reverse proxy file it becomes.</param>
/// <param name="Result">The wizard settings, or why it cannot be imported.</param>
/// <param name="AlreadyExists">A reverse proxy with that file name exists already.</param>
public sealed record NpmImportCandidate(NpmProxyHost Host, string FileName, SiteImportResult Result, bool AlreadyExists)
{
    public bool CanImport => Result.Succeeded && !AlreadyExists;
}
