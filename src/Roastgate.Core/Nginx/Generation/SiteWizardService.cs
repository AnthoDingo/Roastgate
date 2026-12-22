using Roastgate.Core.Hosting;
using Roastgate.Core.Nginx.Modules;
using Roastgate.Core.Nginx.Parsing;
using Roastgate.Core.Settings;
using Roastgate.Core.Sso;

namespace Roastgate.Core.Nginx.Generation;

public sealed class SiteWizardService(
    IConfigStore store,
    AppSettingsService settingsService,
    NginxProbe nginxProbe,
    ModuleDirectiveProbe moduleDirectiveProbe,
    OAuth2ProxySecretStore secretStore
) : ISiteWizardService
{
    private static readonly TimeSpan VersionCacheLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan ModulesCacheLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan DirectivesCacheLifetime = TimeSpan.FromMinutes(5);

    private DateTimeOffset _versionCheckedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _modulesCheckedAt = DateTimeOffset.MinValue;
    private DateTimeOffset _directivesCheckedAt = DateTimeOffset.MinValue;
    private Version? _version;
    private NginxModules _modules = NginxModules.Unknown;
    private ModuleDirectives _directives = ModuleDirectives.Unknown;

    public async Task<SiteSpec> NewSpecAsync(ConfigArea area, CancellationToken cancellationToken = default)
    {
        AppSettings settings = await settingsService.GetAsync(cancellationToken);

        return new SiteSpec
        {
            Kind = area == ConfigArea.Sites ? SiteKind.StaticSite : SiteKind.ReverseProxy,
            RootDirectory = area == ConfigArea.Sites ? "/var/www/" : string.Empty,
            ServeAcmeChallenge = settings.CertbotMode != CertbotMode.Disabled,
        };
    }

    public async Task<WizardPreview> PreviewAsync(ConfigArea area, string name, SiteSpec spec,
        CancellationToken cancellationToken = default)
    {
        string? fileName = ConfigNames.Normalize(area, name);

        if (area == ConfigArea.Whitelists || fileName is null)
        {
            return new WizardPreview(
                [new SpecProblem("Name", "Enter a valid file name.")],
                null
            );
        }

        List<SpecProblem> problems = SiteSpecValidator.Validate(spec).ToList();

        foreach (string whitelist in spec.Whitelists)
        {
            if (
                ConfigNames.Normalize(ConfigArea.Whitelists, whitelist) == whitelist
                && await store.ReadAsync(ConfigArea.Whitelists, whitelist, cancellationToken) is null
            )
            {
                problems.Add(
                    new SpecProblem(
                        nameof(SiteSpec.Whitelists),
                        $"The whitelist \"{whitelist}\" does not exist."
                    )
                );
            }
        }

        if (spec.FancyIndex is not null)
        {
            NginxModules modules = await GetModulesAsync(cancellationToken);

            if (modules.Known && !KnownModule.FancyIndex.IsLoaded(modules))
            {
                problems.Add(
                    new SpecProblem(
                        nameof(SiteSpec.FancyIndex),
                        "The fancyindex module is not loaded in nginx. Install libnginx-mod-http-fancyindex and reload nginx."
                    )
                );
            }
            else if (!spec.FancyIndex.CaseSensitive)
            {
                ModuleDirectives directives = await GetDirectivesAsync(cancellationToken);

                if (
                    directives.Known &&
                    !directives.Supports(KnownModule.FancyIndex, "fancyindex_case_sensitive")
                )
                {
                    problems.Add(
                        new SpecProblem(
                            nameof(SiteSpec.FancyIndex),
                            "This build of the fancyindex module always sorts with case: it has no fancyindex_case_sensitive. Turn case-sensitive sort back on, or install a newer build of the module."
                        )
                    );
                }
            }
        }

        if (problems.Count > 0)
        {
            return new WizardPreview(problems, null);
        }

        AppSettings settings = await settingsService.GetAsync(cancellationToken);
        Version? version = await GetNginxVersionAsync(cancellationToken);
        GenerationContext context = new(new ConfigLocations(settings), settings.AcmeWebroot, fileName, version);

        string body = SiteGenerator.Generate(spec, context);

        return new WizardPreview([], SiteMetadataFormat.Compose(spec, body), version?.ToString());
    }

    /// <summary>The host's nginx version (asked at most every few minutes), or null when nginx cannot be run.</summary>
    private async Task<Version?> GetNginxVersionAsync(CancellationToken cancellationToken)
    {
        if (DateTimeOffset.UtcNow - _versionCheckedAt < VersionCacheLifetime)
        {
            return _version;
        }

        NginxProbeResult probe = await nginxProbe.ProbeAsync(cancellationToken);

        _version = probe.Version is { } text && Version.TryParse(text, out Version? parsed) ? parsed : null;
        _versionCheckedAt = DateTimeOffset.UtcNow;

        return _version;
    }

    public async Task<NginxModules> GetModulesAsync(CancellationToken cancellationToken)
    {
        if (DateTimeOffset.UtcNow - _modulesCheckedAt < ModulesCacheLifetime)
        {
            return _modules;
        }

        _modules = await nginxProbe.ProbeModulesAsync(cancellationToken);
        _modulesCheckedAt = DateTimeOffset.UtcNow;

        return _modules;
    }

    public async Task<ModuleDirectives> GetDirectivesAsync(CancellationToken cancellationToken)
    {
        if (DateTimeOffset.UtcNow - _directivesCheckedAt < DirectivesCacheLifetime)
        {
            return _directives;
        }

        NginxModules modules = await GetModulesAsync(cancellationToken);
        AppSettings settings = await settingsService.GetAsync(cancellationToken);

        string path = Path.Combine(settings.NginxRoot, ".roastgate-probe");

        _directives = await moduleDirectiveProbe.ProbeAsync(modules, path, cancellationToken);
        _directivesCheckedAt = DateTimeOffset.UtcNow;

        return _directives;
    }

    public async Task<ConfigResult> SaveAsync(
        ConfigArea area,
        string name,
        SiteSpec spec,
        bool reload,
        string actor,
        OAuth2ProxySecrets? secrets = null,
        CancellationToken cancellationToken = default
    )
    {
        WizardPreview preview = await PreviewAsync(area, name, spec, cancellationToken);

        if (preview.Text is null)
        {
            string message = "Nothing was saved: " +
                             string.Join(" ", preview.Problems.Select((SpecProblem problem) => problem.Message));

            return new ConfigResult(false, message);
        }

        if (spec.Sso is not { Managed: true, UsesOAuth2Proxy: true })
        {
            return await store.SaveAsync(area, name, preview.Text, reload, actor, cancellationToken);
        }

        // The preview has a text, so the name is valid.
        string fileName = ConfigNames.Normalize(area, name)!;
        OAuth2ProxySecrets? stored = await secretStore.GetAsync(area, fileName, cancellationToken);
        OAuth2ProxySecrets merged = new(
            FirstFilled(secrets?.ClientSecret, stored?.ClientSecret) ?? string.Empty,
            FirstFilled(secrets?.CookieSecret, stored?.CookieSecret) ?? OAuth2ProxySecrets.NewCookieSecret()
        );

        if (merged.ClientSecret.Length == 0)
        {
            return new ConfigResult(false, "Nothing was saved: enter the client secret in the SSO tab.");
        }

        if (merged.ClientSecret.Any(char.IsControl) || merged.CookieSecret.Any(char.IsControl))
        {
            return new ConfigResult(false, "Nothing was saved: a secret holds a control character.");
        }

        if (!OAuth2ProxySecrets.IsValidCookieSecret(merged.CookieSecret))
        {
            return new ConfigResult(false,
                "Nothing was saved: the cookie secret must be 16, 24 or 32 bytes, raw or in URL-safe base64. Leave it empty to generate one.");
        }

        // Before the file: oauth2-proxy is (re)started as soon as the file changes.
        await secretStore.SetAsync(area, fileName, merged, cancellationToken);

        ConfigResult result = await store.SaveAsync(area, name, preview.Text, reload, actor, cancellationToken);

        if (!result.Succeeded)
        {
            await secretStore.SetAsync(area, fileName, stored, CancellationToken.None);
        }

        return result;
    }

    private static string? FirstFilled(string? first, string? second)
    {
        return string.IsNullOrWhiteSpace(first) ? second : first.Trim();
    }

    public async Task<WizardFile?> LoadAsync(
        ConfigArea area,
        string name,
        CancellationToken cancellationToken = default
    )
    {
        ConfigFile? file = await store.ReadAsync(area, name, cancellationToken);

        return file is null
            ? null
            : new WizardFile(file, SiteMetadataFormat.Read(file.Content));
    }

    public async Task<SiteImportResult?> ImportAsync(
        ConfigArea area,
        string name,
        CancellationToken cancellationToken = default
    )
    {
        ConfigFile? file = area == ConfigArea.Whitelists ? null : await store.ReadAsync(area, name, cancellationToken);

        if (file is null)
        {
            return null;
        }

        AppSettings settings = await settingsService.GetAsync(cancellationToken);

        return SiteImporter.Import(file.Content, new ConfigLocations(settings), settings.AcmeWebroot);
    }
}
