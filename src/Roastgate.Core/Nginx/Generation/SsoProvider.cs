namespace Roastgate.Core.Nginx.Generation;

/// <summary>Who signs visitors in before nginx lets them through to a reverse proxy (see <see cref="SsoOptions"/>).</summary>
public enum SsoProvider
{
    /// <summary>No single sign-on.</summary>
    None,

    /// <summary>Microsoft Entra ID (Azure AD), through oauth2-proxy.</summary>
    EntraId,

    /// <summary>Authentik as an OpenID Connect provider, through oauth2-proxy.</summary>
    Authentik,

    /// <summary>Authentik's own proxy outpost, with its nginx integration (no oauth2-proxy).</summary>
    AuthentikOutpost,

    /// <summary>Keycloak, through oauth2-proxy.</summary>
    Keycloak,

    /// <summary>Google, through oauth2-proxy.</summary>
    Google,

    /// <summary>GitHub, through oauth2-proxy.</summary>
    GitHub,

    /// <summary>Any OpenID Connect provider, through oauth2-proxy.</summary>
    Oidc,
}
