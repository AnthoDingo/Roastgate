using System.Text.Json.Serialization;

namespace Roastgate.Core.Nginx.Generation;

/// <summary>
/// Single sign-on in front of a reverse proxy (see <see cref="SiteSpec.Sso"/>), with nginx's <c>auth_request</c>. nginx
/// asks an authentication service: an oauth2-proxy that Roastgate runs for the site, or the Authentik outpost. Only
/// <see cref="Provider"/>, <see cref="Url"/>, <see cref="SkipPaths"/> and <see cref="PassUserHeaders"/> reach the nginx
/// directives; the other values are for oauth2-proxy. The whole record is stored in clear in the generated file, so it
/// never holds a secret (see <see cref="Sso.OAuth2ProxySecretStore"/>).
/// </summary>
public sealed record SsoOptions
{
    public SsoProvider Provider { get; init; } = SsoProvider.None;

    /// <summary>
    /// Roastgate runs the oauth2-proxy at <see cref="Url"/>. False in files from before it did: theirs runs elsewhere.
    /// </summary>
    public bool Managed { get; init; }

    [JsonIgnore]
    public bool UsesOAuth2Proxy => Provider is not (SsoProvider.None or SsoProvider.AuthentikOutpost);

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
