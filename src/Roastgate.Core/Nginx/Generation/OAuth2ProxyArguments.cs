namespace Roastgate.Core.Nginx.Generation;

/// <summary>
/// The oauth2-proxy arguments that match the nginx side of <see cref="SsoOptions"/>. The two secrets are not among them.
/// </summary>
public static class OAuth2ProxyArguments
{
    /// <summary>The arguments for a validated spec whose <see cref="SsoOptions.UsesOAuth2Proxy"/> is true.</summary>
    public static IReadOnlyList<string> For(SiteSpec spec)
    {
        SsoOptions sso = spec.Sso is { UsesOAuth2Proxy: true } options
            ? options
            : throw new ArgumentException("This site does not go through oauth2-proxy.", nameof(spec));

        List<string> arguments = [$"--http-address={new Uri(sso.Url).Authority}"];

        switch (sso.Provider)
        {
            case SsoProvider.EntraId:
                arguments.Add("--provider=entra-id");
                arguments.Add($"--oidc-issuer-url=https://login.microsoftonline.com/{sso.TenantId}/v2.0");
                break;
            case SsoProvider.Keycloak:
                arguments.Add("--provider=keycloak-oidc");
                arguments.Add($"--oidc-issuer-url={sso.IssuerUrl}");
                break;
            case SsoProvider.Google:
                arguments.Add("--provider=google");
                break;
            case SsoProvider.GitHub:
                arguments.Add("--provider=github");
                break;
            default:
                arguments.Add("--provider=oidc");
                arguments.Add($"--oidc-issuer-url={sso.IssuerUrl}");
                break;
        }

        arguments.Add($"--client-id={sso.ClientId}");
        arguments.Add($"--redirect-url={RedirectUrl(spec)}");

        if (!spec.EnableTls)
        {
            arguments.Add("--cookie-secure=false");
        }

        if (sso.EmailDomains.Count == 0)
        {
            arguments.Add("--email-domain=*");
        }

        arguments.AddRange(sso.EmailDomains.Select((string domain) => $"--email-domain={domain}"));

        if (sso.Provider is not (SsoProvider.Google or SsoProvider.GitHub))
        {
            arguments.AddRange(sso.AllowedGroups.Select((string group) => $"--allowed-group={group}"));
        }

        arguments.Add("--reverse-proxy=true");
        arguments.Add("--trusted-proxy-ip=127.0.0.1");
        arguments.Add("--set-xauthrequest=true");
        arguments.Add("--upstream=static://202");

        // Without the tokens of the provider, which nothing here uses, the cookie fits in nginx's default buffers.
        arguments.Add("--session-cookie-minimal=true");

        // nginx asks /oauth2/auth for every single request.
        arguments.Add("--exclude-logging-path=/oauth2/auth");

        return arguments;
    }

    /// <summary>The URL to register with the identity provider, or null while the site has no exact domain name.</summary>
    public static string? RedirectUrl(SiteSpec spec)
    {
        string? host = spec.ServerNames.FirstOrDefault((string name) => name != "_" && !name.StartsWith('*'));

        if (host is null)
        {
            return null;
        }

        int port = spec.EnableTls ? spec.HttpsPort : spec.HttpPort;
        string authority = port == (spec.EnableTls ? 443 : 80) ? host : $"{host}:{port}";

        return $"{(spec.EnableTls ? "https" : "http")}://{authority}/oauth2/callback";
    }
}
