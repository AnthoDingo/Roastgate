using System.Text;
using Roastgate.Core.Extensions;

namespace Roastgate.Core.Nginx.Generation;

/// <summary>
/// Turns a validated <see cref="SiteSpec"/> into nginx configuration text. It does no validation of its own.
/// </summary>
public static class SiteGenerator
{
    public static string Generate(SiteSpec spec, GenerationContext context)
    {
        NginxWriter writer = new();

        string upgradeVariable = "$rg_upgrade_" + VariableSuffix(context.FileName);

        if (spec.Kind == SiteKind.ReverseProxy && spec.Websockets)
        {
            writer.Open($"map $http_upgrade {upgradeVariable}");
            writer.Line("default upgrade;");
            writer.Line("''      close;");
            writer.Close();
            writer.Blank();
        }

        bool redirectToHttps = spec.EnableTls && spec.ForceHttps;

        WriteServer(writer, spec, context, tls: false, redirect: redirectToHttps, upgradeVariable);

        if (spec.EnableTls)
        {
            writer.Blank();
            WriteServer(writer, spec, context, tls: true, redirect: false, upgradeVariable);
        }

        return writer.ToString();
    }

    private static void WriteServer(NginxWriter writer, SiteSpec spec, GenerationContext context, bool tls,
        bool redirect, string upgradeVariable)
    {
        int port = tls ? spec.HttpsPort : spec.HttpPort;

        // Only the server block that proxies the upstream asks for a sign-in; a redirect to HTTPS does not.
        SsoOptions? sso = !redirect && spec.Kind == SiteKind.ReverseProxy &&
                          spec.Sso is { Provider: not SsoProvider.None } options
            ? options
            : null;

        writer.Open("server");

        string parameters = tls ? (spec.Http2 && !context.UsesHttp2Directive ? " ssl http2" : " ssl") : string.Empty;

        writer.Line($"listen {port}{parameters};");

        if (spec.Ipv6)
        {
            writer.Line($"listen [::]:{port}{parameters};");
        }

        if (tls && spec.Http2 && context.UsesHttp2Directive)
        {
            writer.Line("http2 on;");
        }

        writer.Line($"server_name {string.Join(' ', spec.ServerNames)};");

        if (tls)
        {
            writer.Blank();
            writer.Line($"ssl_certificate {spec.CertificatePath};");
            writer.Line($"ssl_certificate_key {spec.CertificateKeyPath};");
            writer.Line("ssl_protocols TLSv1.2 TLSv1.3;");
        }

        WriteAccess(writer, spec, context, sso is not null);

        if (!redirect)
        {
            WriteLimitsAndHeaders(writer, spec, tls);
        }

        if (sso is not null)
        {
            WriteSsoServerLines(writer, sso);
        }

        if (spec.ServeAcmeChallenge)
        {
            writer.Blank();
            writer.Open("location ^~ /.well-known/acme-challenge/");

            if (spec.Whitelists.Count > 0)
            {
                writer.Line("allow all;");
            }

            if (sso is not null)
            {
                writer.Line("auth_request off;");
            }

            writer.Line($"root {context.AcmeWebroot};");
            writer.Close();
        }

        if (redirect)
        {
            string authority = spec.HttpsPort == 443 ? "$host" : $"$host:{spec.HttpsPort}";

            writer.Blank();
            writer.Open("location /");
            writer.Line($"return 301 https://{authority}$request_uri;");
            writer.Close();
        }
        else
        {
            if (!string.IsNullOrWhiteSpace(spec.ExtraServerDirectives))
            {
                writer.Blank();
                writer.Lines(spec.ExtraServerDirectives);
            }

            writer.Blank();

            if (spec.Kind == SiteKind.ReverseProxy)
            {
                if (sso is not null)
                {
                    WriteSsoLocations(writer, sso);

                    foreach (string path in sso.SkipPaths)
                    {
                        WriteProxyLocation(writer, spec, upgradeVariable, path, null);
                        writer.Blank();
                    }
                }

                WriteProxyLocation(writer, spec, upgradeVariable, "/", sso);
            }
            else
            {
                WriteStaticLocations(writer, spec);
            }
        }

        writer.Close();
    }

    private static void WriteAccess(NginxWriter writer, SiteSpec spec, GenerationContext context, bool sso)
    {
        if (spec.Whitelists.Count == 0)
        {
            return;
        }

        writer.Blank();

        foreach (string whitelist in spec.Whitelists)
        {
            writer.Line($"include {context.Locations.WhitelistIncludePath(whitelist)};");
        }

        writer.Line("deny all;");

        string? deniedReturn = spec.DeniedBehavior switch
        {
            DeniedBehavior.Redirect => $"return 302 {spec.DeniedUrl};",
            DeniedBehavior.NotFound => "return 404;",
            DeniedBehavior.CloseConnection => "return 444;",
            // The case Forbidden is already handled and do not require another block
            _ => null,
        };

        if (deniedReturn is null)
        {
            return;
        }

        writer.Blank();
        writer.Line("error_page 403 = @rg_denied;");
        writer.Blank();
        writer.Open("location @rg_denied");
        writer.Line("allow all;");

        if (sso)
        {
            writer.Line("auth_request off;");
        }

        writer.Line(deniedReturn);
        writer.Close();
    }

    private static void WriteLimitsAndHeaders(NginxWriter writer, SiteSpec spec, bool tls)
    {
        bool hasLimit = !string.IsNullOrWhiteSpace(spec.MaxBodySize);

        if (hasLimit || spec.SecurityHeaders || (tls && spec.Hsts) || spec.BlockCommonExploits)
        {
            writer.Blank();
        }

        if (hasLimit)
        {
            writer.Line($"client_max_body_size {spec.MaxBodySize};");
        }

        if (spec.SecurityHeaders)
        {
            writer.Line("add_header X-Content-Type-Options nosniff always;");
            writer.Line("add_header X-Frame-Options SAMEORIGIN always;");
            writer.Line("add_header Referrer-Policy strict-origin-when-cross-origin always;");
        }

        if (tls && spec.Hsts)
        {
            writer.Line("add_header Strict-Transport-Security \"max-age=31536000\" always;");
        }

        if (spec.BlockCommonExploits)
        {
            writer.Line("if ($request_method ~* \"^(TRACE|TRACK)$\") { return 405; }");
            writer.Open("location ~ /\\.(?!well-known)");
            writer.Line("deny all;");
            writer.Close();
        }
    }

    /// <summary>
    /// Writes a location that proxies to the upstream: the main one (<paramref name="path"/> /, signed in through
    /// <paramref name="sso"/> when there is one), or a path that skips the sign-in (<paramref name="sso"/> null).
    /// </summary>
    private static void WriteProxyLocation(NginxWriter writer, SiteSpec spec, string upgradeVariable, string path,
        SsoOptions? sso)
    {
        bool main = path == "/";

        writer.Open($"location {path}");

        if (!main)
        {
            writer.Line("auth_request off;");
        }

        writer.Line($"proxy_pass {ProxyPassTarget(spec.Upstream, path)};");
        writer.Line("proxy_http_version 1.1;");

        if (spec.Upstream.StartsWith("https://", StringComparison.Ordinal))
        {
            writer.Line("proxy_ssl_server_name on;");
        }

        writer.Line("proxy_set_header Host $host;");
        writer.Line("proxy_set_header X-Real-IP $remote_addr;");
        writer.Line("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;");
        writer.Line("proxy_set_header X-Forwarded-Proto $scheme;");
        writer.Line("proxy_set_header X-Forwarded-Host $host;");

        if (spec.Websockets)
        {
            writer.Line("proxy_set_header Upgrade $http_upgrade;");
            writer.Line($"proxy_set_header Connection {upgradeVariable};");
        }

        if (spec.ProxyTimeoutSeconds is { } timeout)
        {
            writer.Line($"proxy_read_timeout {timeout}s;");
            writer.Line($"proxy_send_timeout {timeout}s;");
        }

        if (sso is { PassUserHeaders: true })
        {
            WriteSsoUserHeaders(writer, sso);
        }

        if (main && !string.IsNullOrWhiteSpace(spec.ExtraLocationDirectives))
        {
            writer.Lines(spec.ExtraLocationDirectives);
        }

        writer.Close();
    }

    /// <summary>
    /// The proxy_pass of a location. With a path in the upstream, nginx replaces the location prefix by that path, so
    /// a location other than / must append its own path to keep the request where it was going.
    /// </summary>
    private static string ProxyPassTarget(string upstream, string path)
    {
        int pathStart = upstream.IndexOf('/', upstream.IndexOf("://", StringComparison.Ordinal) + 3);

        return pathStart < 0 ? upstream : upstream + path.TrimStart('/');
    }

    private static void WriteSsoServerLines(NginxWriter writer, SsoOptions sso)
    {
        // At server level, so that every location (the extra directives included) asks for a sign-in unless it turns
        // it off.
        writer.Blank();

        if (sso.Provider == SsoProvider.AuthentikOutpost)
        {
            writer.Line("auth_request /outpost.goauthentik.io/auth/nginx;");
            writer.Line("error_page 401 = @goauthentik_proxy_signin;");
        }
        else
        {
            // /oauth2/start sends the visitor to the identity provider and back to X-Auth-Request-Redirect, which is
            // $request_uri: the original request, as an internal redirect does not change it.
            writer.Line("auth_request /oauth2/auth;");
            writer.Line("error_page 401 = /oauth2/start;");
        }
    }

    private static void WriteSsoLocations(NginxWriter writer, SsoOptions sso)
    {
        if (sso.Provider == SsoProvider.AuthentikOutpost)
        {
            writer.Open("location /outpost.goauthentik.io");
            writer.Line("auth_request off;");
            writer.Line($"proxy_pass {sso.Url}/outpost.goauthentik.io;");
            writer.Line("proxy_set_header Host $host;");
            writer.Line("proxy_set_header X-Original-URL $scheme://$http_host$request_uri;");
            writer.Line("proxy_set_header Content-Length \"\";");
            writer.Line("proxy_pass_request_body off;");
            writer.Close();
            writer.Blank();

            writer.Open("location @goauthentik_proxy_signin");
            writer.Line("auth_request off;");
            writer.Line("return 302 /outpost.goauthentik.io/start?rd=$scheme://$http_host$request_uri;");
            writer.Close();
            writer.Blank();

            return;
        }

        writer.Open("location /oauth2/");
        writer.Line("auth_request off;");
        writer.Line($"proxy_pass {sso.Url};");
        writer.Line("proxy_set_header Host $host;");
        writer.Line("proxy_set_header X-Real-IP $remote_addr;");
        writer.Line("proxy_set_header X-Forwarded-Proto $scheme;");
        writer.Line("proxy_set_header X-Auth-Request-Redirect $request_uri;");
        writer.Close();
        writer.Blank();

        writer.Open("location = /oauth2/auth");
        writer.Line("auth_request off;");
        writer.Line($"proxy_pass {sso.Url};");
        writer.Line("proxy_set_header Host $host;");
        writer.Line("proxy_set_header X-Real-IP $remote_addr;");
        writer.Line("proxy_set_header X-Forwarded-Proto $scheme;");
        writer.Line("proxy_set_header X-Forwarded-Uri $request_uri;");
        writer.Line("proxy_set_header Content-Length \"\";");
        writer.Line("proxy_pass_request_body off;");
        writer.Close();
        writer.Blank();
    }

    private static void WriteSsoUserHeaders(NginxWriter writer, SsoOptions sso)
    {
        if (sso.Provider == SsoProvider.AuthentikOutpost)
        {
            string[] names = ["username", "groups", "email", "name", "uid"];

            foreach (string name in names)
            {
                writer.Line($"auth_request_set $authentik_{name} $upstream_http_x_authentik_{name};");
            }

            foreach (string name in names)
            {
                writer.Line($"proxy_set_header X-authentik-{name} $authentik_{name};");
            }

            return;
        }

        // oauth2-proxy sends these with --set-xauthrequest.
        writer.Line("auth_request_set $rg_sso_user $upstream_http_x_auth_request_user;");
        writer.Line("auth_request_set $rg_sso_email $upstream_http_x_auth_request_email;");
        writer.Line("proxy_set_header X-User $rg_sso_user;");
        writer.Line("proxy_set_header X-Email $rg_sso_email;");
    }

    private static void WriteStaticLocations(NginxWriter writer, SiteSpec spec)
    {
        writer.Line($"root {spec.RootDirectory};");
        writer.Line("index index.html index.htm;");
        writer.Blank();

        WriteDotDirectoryExceptions(writer, spec);

        writer.Open("location /");
        writer.Line(spec.SpaFallback ? "try_files $uri $uri/ /index.html;" : "try_files $uri $uri/ =404;");

        if (spec.FancyIndex is { } fancyIndex)
        {
            WriteFancyIndex(writer, fancyIndex);
        }

        if (!string.IsNullOrWhiteSpace(spec.ExtraLocationDirectives))
        {
            writer.Lines(spec.ExtraLocationDirectives);
        }

        writer.Close();

        if (spec.CacheStaticAssets)
        {
            // "expires" rather than add_header: add_header in a location would drop the security headers of the server
            // block.
            writer.Blank();
            writer.Open("location ~* \\.(?:css|js|mjs|jpg|jpeg|gif|png|svg|ico|webp|avif|woff2?)$");
            writer.Line("expires 30d;");
            writer.Line("try_files $uri =404;");
            writer.Close();
        }
    }

    private static void WriteDotDirectoryExceptions(NginxWriter writer, SiteSpec spec)
    {
        if (spec.FancyIndex is not { } options || !spec.BlockCommonExploits)
        {
            return;
        }

        IEnumerable<string> directories = DotDirectories(options);

        foreach (string directory in directories)
        {
            writer.Open($"location ^~ {directory}/");
            writer.Line("try_files $uri =404;");
            writer.Close();
            writer.Blank();
        }
    }

    /// <summary>
    /// A variable name suffix that is unique per config file (nginx refuses two maps that define the same variable).
    /// </summary>
    internal static string VariableSuffix(string fileName)
    {
        string name = fileName.EndsWith(ConfigNames.ConfigSuffix, StringComparison.Ordinal)
            ? fileName[..^ConfigNames.ConfigSuffix.Length]
            : fileName;

        StringBuilder builder = new();

        foreach (char character in name.ToLowerInvariant())
        {
            builder.Append(char.IsAsciiLetterOrDigit(character) ? character : '_');
        }

        return builder.ToString();
    }

    private static void WriteFancyIndex(NginxWriter writer, FancyIndexOptions options)
    {
        writer.Line("fancyindex on;");
        writer.Line($"fancyindex_exact_size {BooleanToOnOff(options.ExactSize)};");
        writer.Line($"fancyindex_localtime {BooleanToOnOff(options.LocalTime)};");
        writer.Line($"fancyindex_show_path {BooleanToOnOff(options.ShowPath)};");
        writer.Line($"fancyindex_directories_first {BooleanToOnOff(options.DirectoriesFirst)};");

        // Only written when turned off, on being the module's default: a build without the directive (0.5.2 in Debian
        // and Ubuntu) still accepts the file. Turning it off on such a build is refused by the wizard, which asks nginx
        // first (ModuleDirectiveProbe).
        if (!options.CaseSensitive)
        {
            writer.Line("fancyindex_case_sensitive off;");
        }

        writer.Line($"fancyindex_show_dotfiles {BooleanToOnOff(options.ShowDotFiles)};");
        writer.Line($"fancyindex_hide_symlinks {BooleanToOnOff(options.HideSymlinks)};");
        writer.Line($"fancyindex_hide_parent_dir {BooleanToOnOff(options.HideParentDir)};");
        writer.Line($"fancyindex_default_sort {options.DefaultSort.GetDescription()};");
        writer.Line($"fancyindex_time_format \"{options.TimeFormat}\";");

        if (!string.IsNullOrWhiteSpace(options.Header))
        {
            writer.Line($"fancyindex_header \"{options.Header}\";");
        }

        if (!string.IsNullOrWhiteSpace(options.Footer))
        {
            writer.Line($"fancyindex_footer \"{options.Footer}\";");
        }

        if (!string.IsNullOrWhiteSpace(options.CssHref))
        {
            writer.Line($"fancyindex_css_href \"{options.CssHref}\";");
        }

        if (options.Ignore.Count > 0)
        {
            writer.Line($"fancyindex_ignore {string.Join(' ', options.Ignore)};");
        }
    }

    private static string BooleanToOnOff(bool value)
    {
        return value ? "on" : "off";
    }

    internal static IReadOnlyList<string> DotDirectories(FancyIndexOptions options)
    {
        string?[] paths = [options.Header, options.Footer, options.CssHref];

        return paths
            .OfType<string>()
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Where(path => path.Contains('/'))
            .Select(path => path[..path.LastIndexOf('/')])
            .Where(path => path.Split('/').Any(segment => segment.StartsWith('.')))
            .Distinct()
            .ToList();
    }
}
