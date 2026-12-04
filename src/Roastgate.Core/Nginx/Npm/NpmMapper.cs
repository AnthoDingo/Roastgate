using System.Text.Json;
using System.Text.RegularExpressions;
using Roastgate.Core.Nginx.Generation;
using Roastgate.Core.Nginx.Parsing;

namespace Roastgate.Core.Nginx.Npm;

/// <summary>Turns an Nginx Proxy Manager proxy host into wizard settings, or says why it cannot.</summary>
public static partial class NpmMapper
{
    [GeneratedRegex(@"^[a-z0-9][a-z0-9._-]{0,60}\z")]
    private static partial Regex CertificateNamePattern();

    public static SiteImportResult Map(
        NpmProxyHost host,
        SiteSpec baseSpec,
        string letsEncryptDirectory
    )
    {
        List<string> notes = [];
        List<string> blockers = [];

        if (host.DomainNames.Count == 0)
        {
            blockers.Add("It has no domain name.");
        }

        if (host.AccessListId > 0)
        {
            // Importing without it would expose the upstream to everyone.
            blockers.Add(
                $"It is protected by the NPM access list #{host.AccessListId}. Recreate it as a whitelist, then build this reverse proxy with the wizard."
            );
        }

        if (HasLocations(host.Locations))
        {
            blockers.Add("It has custom locations, which the wizard does not support.");
        }

        string certificatePath = string.Empty;
        string keyPath = string.Empty;

        if (host.CertificateId > 0)
        {
            if (host.CertificateProvider is null)
            {
                blockers.Add($"Its certificate #{host.CertificateId} is missing from the NPM database.");
            }
            else
            {
                string name = CertificateName(host);
                string directory = $"{letsEncryptDirectory.TrimEnd('/')}/live/{name}";

                certificatePath = directory + "/fullchain.pem";
                keyPath = directory + "/privkey.pem";

                if (host.CertificateProvider == "letsencrypt")
                {
                    notes.Add($"Its certificate is copied into the certificates as {name}, renewed through the HTTP challenge.");

                    if (host.CertificateDomains.Any(domain => domain.StartsWith("*.", StringComparison.Ordinal)))
                    {
                        notes.Add("The certificate has a wildcard: the HTTP challenge cannot renew it, issue it again by DNS before it expires.");
                    }
                }
                else
                {
                    notes.Add($"Its uploaded certificate is copied into the certificates as {name}. It is not renewed.");
                }
            }
        }

        if (host.CachingEnabled)
        {
            notes.Add("NPM's asset caching is not imported.");
        }

        if (host.HstsEnabled && host.HstsSubdomains)
        {
            notes.Add("HSTS is imported without includeSubDomains.");
        }

        if (!string.IsNullOrWhiteSpace(host.AdvancedConfig))
        {
            notes.Add("NPM's advanced configuration is copied as extra server directives: check it.");
        }

        if (!host.Enabled)
        {
            notes.Add("It is disabled in NPM, so it is imported disabled.");
        }

        if (blockers.Count > 0)
        {
            return new SiteImportResult(null, notes, blockers);
        }

        bool tls = host.CertificateId > 0;

        SiteSpec spec = baseSpec with
        {
            Kind = SiteKind.ReverseProxy,
            ServerNames = host.DomainNames,
            Upstream = host.Upstream,
            Websockets = host.AllowWebsocketUpgrade,
            EnableTls = tls,
            CertificatePath = certificatePath,
            CertificateKeyPath = keyPath,
            ForceHttps = tls && host.SslForced,
            Http2 = host.Http2Support,
            Hsts = tls && host.HstsEnabled,
            BlockCommonExploits = host.BlockExploits,
            ExtraServerDirectives = string.IsNullOrWhiteSpace(host.AdvancedConfig) ? null : host.AdvancedConfig.Trim(),
        };

        return new SiteImportResult(spec, notes, []);
    }

    /// <summary>
    /// The certificate's lineage name: its first domain (a leading <c>*.</c> becomes <c>wildcard.</c>), or <c>npm-ID</c>.
    /// </summary>
    public static string CertificateName(NpmProxyHost host)
    {
        string candidate = (host.CertificateDomains.FirstOrDefault() ?? string.Empty)
            .ToLowerInvariant()
            .Replace("*.", "wildcard.", StringComparison.Ordinal);

        return CertificateNamePattern().IsMatch(candidate) ? candidate : $"npm-{host.CertificateId}";
    }

    /// <summary>The first domain (a leading <c>*.</c> becomes <c>wildcard.</c>), or <c>npm-ID</c> when it does not fit.</summary>
    public static string FileName(NpmProxyHost host)
    {
        string? first = host.DomainNames.FirstOrDefault();
        string candidate = first is null ? string.Empty : first.Replace("*.", "wildcard.", StringComparison.Ordinal);

        return ConfigNames.Normalize(ConfigArea.ReverseProxies, candidate)
               ?? ConfigNames.Normalize(ConfigArea.ReverseProxies, $"npm-{host.Id}")!;
    }

    private static bool HasLocations(string? locations)
    {
        if (string.IsNullOrWhiteSpace(locations))
        {
            return false;
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(locations);

            return document.RootElement.ValueKind != JsonValueKind.Array || document.RootElement.GetArrayLength() > 0;
        }
        catch (JsonException)
        {
            return true;
        }
    }
}
