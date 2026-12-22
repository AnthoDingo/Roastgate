namespace Roastgate.Core.Sso;

/// <summary>The oauth2-proxy process one site needs.</summary>
/// <param name="Site">The area and file name of the site, for example ReverseProxies/app.conf.</param>
/// <param name="Secrets">Null when they are missing: the process cannot be started.</param>
public sealed record OAuth2ProxyInstance(string Site, IReadOnlyList<string> Arguments, OAuth2ProxySecrets? Secrets)
{
    /// <summary>True when a process started for <paramref name="other"/> can keep running for this one.</summary>
    public bool Matches(OAuth2ProxyInstance other)
    {
        return Site == other.Site && Secrets == other.Secrets && Arguments.SequenceEqual(other.Arguments);
    }
}
