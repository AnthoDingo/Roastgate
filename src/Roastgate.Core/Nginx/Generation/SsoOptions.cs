namespace Roastgate.Core.Nginx.Generation;

/// <summary>
/// Single sign-on in front of a reverse proxy (see <see cref="SiteSpec.Sso"/>), with nginx's <c>auth_request</c>. nginx
/// asks an authentication service that runs elsewhere: oauth2-proxy, or the Authentik outpost. Only
/// <see cref="Provider"/>, <see cref="Url"/>, <see cref="SkipPaths"/> and <see cref="PassUserHeaders"/> reach the nginx
/// directives; the other values only fill the oauth2-proxy command line the wizard shows. The whole record is stored
/// in clear in the generated file, so it never holds a secret.
/// </summary>
public sealed record SsoOptions
{
    public SsoProvider Provider { get; init; } = SsoProvider.None;

    /// <summary>Address of oauth2-proxy or of the Authentik outpost, for example http://127.0.0.1:4180 (no path).</summary>
    public string Url { get; init; } = string.Empty;

    /// <summary>Directory (tenant) ID of Microsoft Entra ID.</summary>
    public string? TenantId { get; init; }

    /// <summary>OpenID Connect issuer URL (Authentik, Keycloak, generic OIDC).</summary>
    public string? IssuerUrl { get; init; }

    /// <summary>Client (application) ID registered with the identity provider.</summary>
    public string? ClientId { get; init; }

    /// <summary>Email domains allowed to sign in. Empty lets every authenticated user in.</summary>
    public IReadOnlyList<string> EmailDomains { get; init; } = [];

    /// <summary>Groups allowed to sign in. Empty does not filter on groups.</summary>
    public IReadOnlyList<string> AllowedGroups { get; init; } = [];

    /// <summary>URL path prefixes served without authentication, for example /api/health.</summary>
    public IReadOnlyList<string> SkipPaths { get; init; } = [];

    /// <summary>
    /// Pass the signed-in user to the upstream in headers (X-User and X-Email, or Authentik's X-authentik-*).
    /// </summary>
    public bool PassUserHeaders { get; init; } = true;
}
