using System.Text;

namespace Roastgate.Core.Nginx.Generation;

/// <summary>
/// The oauth2-proxy command line that matches the nginx side of <see cref="SsoOptions"/>. Roastgate does not run
/// oauth2-proxy: this is shown to the user, with placeholders for the secrets, which are never stored.
/// </summary>
public static class OAuth2ProxyCommand
{
    /// <summary>The command line, or null when the provider does not go through oauth2-proxy.</summary>
    public static string? For(SiteSpec spec)
    {
        if (spec.Sso is not { } sso || sso.Provider is SsoProvider.None or SsoProvider.AuthentikOutpost)
        {
            return null;
        }

        List<string> arguments = [];

        int port = Uri.TryCreate(sso.Url, UriKind.Absolute, out Uri? address) ? address.Port : 4180;
        arguments.Add($"--http-address=0.0.0.0:{port}");

        string issuer = Placeholder(sso.IssuerUrl, "issuer-url");

        switch (sso.Provider)
        {
            case SsoProvider.EntraId:
                arguments.Add("--provider=entra-id");
                arguments.Add(
                    $"--oidc-issuer-url=https://login.microsoftonline.com/{Placeholder(sso.TenantId, "tenant-id")}/v2.0");
                break;
            case SsoProvider.Keycloak:
                arguments.Add("--provider=keycloak-oidc");
                arguments.Add($"--oidc-issuer-url={issuer}");
                break;
            case SsoProvider.Google:
                arguments.Add("--provider=google");
                break;
            case SsoProvider.GitHub:
                arguments.Add("--provider=github");
                break;
            default:
                arguments.Add("--provider=oidc");
                arguments.Add($"--oidc-issuer-url={issuer}");
                break;
        }

        arguments.Add($"--client-id={Placeholder(sso.ClientId, "client-id")}");
        arguments.Add("--client-secret=<client-secret>");
        arguments.Add("--cookie-secret=<cookie-secret>");

        string host = spec.ServerNames.FirstOrDefault((string name) => name != "_" && !name.StartsWith('*')) ??
                      "<host>";
        int publicPort = spec.EnableTls ? spec.HttpsPort : spec.HttpPort;
        string authority = publicPort == (spec.EnableTls ? 443 : 80) ? host : $"{host}:{publicPort}";

        arguments.Add($"--redirect-url={(spec.EnableTls ? "https" : "http")}://{authority}/oauth2/callback");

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
        arguments.Add("--set-xauthrequest=true");
        arguments.Add("--upstream=static://202");

        StringBuilder builder = new();

        builder.Append("# Cookie secret: openssl rand -base64 32 | tr -- '+/' '-_'\n");
        builder.Append("oauth2-proxy");

        foreach (string argument in arguments)
        {
            builder.Append(" \\\n  ").Append(argument);
        }

        return builder.Append('\n').ToString();
    }

    private static string Placeholder(string? value, string name)
    {
        return string.IsNullOrWhiteSpace(value) ? $"<{name}>" : value.Trim();
    }
}
