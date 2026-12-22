using Microsoft.AspNetCore.Components;
using MudBlazor;
using Roastgate.Core.Certificates;
using Roastgate.Core.Hosting;
using Roastgate.Core.Nginx;
using Roastgate.Core.Nginx.Generation;
using Roastgate.Core.Nginx.Modules;
using Roastgate.Core.Settings;
using Roastgate.Core.Sso;
using Roastgate.Web.Services;

namespace Roastgate.Web.Components.Wizard;

public partial class SiteWizardView
{
    [Inject] private ISiteWizardService Wizard { get; set; } = null!;
    [Inject] private IConfigStore Store { get; set; } = null!;
    [Inject] private ICertificateCatalog Catalog { get; set; } = null!;
    [Inject] private ICertificateService Certificates { get; set; } = null!;
    [Inject] private AppSettingsService SettingsService { get; set; } = null!;
    [Inject] private OAuth2ProxyManager OAuth2Proxies { get; set; } = null!;
    [Inject] private OAuth2ProxySecretStore Secrets { get; set; } = null!;
    [Inject] private CurrentUser User { get; set; } = null!;
    [Inject] private NavigationManager Navigation { get; set; } = null!;
    [Inject] private ISnackbar Snackbar { get; set; } = null!;

    [Parameter, EditorRequired] public ConfigArea Area { get; set; }
    [Parameter] public string? Name { get; set; }

    private readonly HashSet<string> _selectedWhitelists = new(StringComparer.Ordinal);
    private WizardForm _form = new();
    private IReadOnlyList<string> _availableWhitelists = [];
    private IReadOnlyList<CertificateInfo> _certificates = [];
    private IReadOnlyList<string> _importNotes = [];
    private IReadOnlyList<string> _importBlockers = [];
    private SiteKind _kind;
    private MetadataStatus _status = MetadataStatus.None;
    private WizardPreview? _preview;
    private ConfigResult? _result;
    private CertificateOperation? _certificateResult;
    private NginxModules _modules = NginxModules.Unknown;
    private ModuleDirectives _directives = ModuleDirectives.Unknown;
    private string _fileName = string.Empty;
    private string? _loadedName;
    private bool _loaded;
    private bool _isNew;
    private bool _notFound;
    private bool _isBusy;
    private bool _reload = true;
    private bool _showValidation;
    private bool _hasStoredSecrets;
    private bool _externalOAuth2Proxy;
    private int _tab;
    private int _previewedTab = -1;

    private AreaInfo Info => AreaInfo.For(Area);

    /// <summary>The SSO tab only exists for reverse proxies, so the Preview tab moves with it.</summary>
    private int PreviewTab => _kind == SiteKind.ReverseProxy ? 5 : 4;

    private OAuth2ProxySecrets EnteredSecrets => new(_form.SsoClientSecret, _form.SsoCookieSecret);

    private IReadOnlyList<SpecProblem> Problems => SiteSpecValidator.Validate(ToSpec());

    private string? FirstDomain => ParseNames(_form.ServerNames).FirstOrDefault();

    private CertificateInfo? SelectedCertificate => _certificates
        .FirstOrDefault(certificate => certificate.FullChainPath == _form.CertificatePath);

    private bool FancyIndexModuleMissing => _modules.Known && !KnownModule.FancyIndex.IsLoaded(_modules);

    private bool FancyIndexCaseSensitiveAvailable
        => !_directives.Known ||
           _directives.Supports(KnownModule.FancyIndex, "fancyindex_case_sensitive") ||
           !_form.FancyIndexCaseSensitive;

    private List<string> UncoveredNames(CertificateInfo certificate)
    {
        return ParseNames(_form.ServerNames).Where((string name) => name != "_" && !certificate.Covers(name)).ToList();
    }

    private void SelectCertificate(string? name)
    {
        CertificateInfo? certificate = _certificates.FirstOrDefault(item => item.Name == name);

        _form.CertificatePath = certificate?.FullChainPath ?? string.Empty;
        _form.CertificateKeyPath = certificate?.PrivateKeyPath ?? string.Empty;
    }

    private string EffectiveName => string.IsNullOrWhiteSpace(_form.Name)
        ? FirstDomain ?? string.Empty
        : _form.Name.Trim();

    private string PreviewFileName => ConfigNames.Normalize(Area, EffectiveName) ?? "(no name yet)";

    protected override async Task OnParametersSetAsync()
    {
        if (_loaded && _loadedName == Name)
        {
            return;
        }

        _loaded = true;
        _loadedName = Name;
        _isNew = string.IsNullOrWhiteSpace(Name);
        _importNotes = [];
        _importBlockers = [];
        _selectedWhitelists.Clear();

        ConfigListing whitelists = await Store.ListAsync(ConfigArea.Whitelists);

        _availableWhitelists = whitelists.Entries.Select(entry => entry.Name).ToList();
        _certificates = (await Catalog.ListAsync()).Certificates
            .Select(entry => entry.Certificate)
            .ToList();

        _modules = await Wizard.GetModulesAsync();

        if (KnownModule.FancyIndex.IsLoaded(_modules))
        {
            _directives = await Wizard.GetDirectivesAsync();
        }

        SiteSpec spec = await Wizard.NewSpecAsync(Area);

        if (!_isNew)
        {
            WizardFile? existing = await Wizard.LoadAsync(Area, Name!);

            if (existing is null)
            {
                _notFound = true;
                return;
            }

            _fileName = existing.File.Name;
            _status = existing.Metadata.Status;

            if (existing.Metadata.Spec is { } stored)
            {
                spec = stored;
            }
            else if (await Wizard.ImportAsync(Area, Name!) is { } import)
            {
                _importNotes = import.Notes;
                _importBlockers = import.Blockers;

                if (import.Spec is { } imported)
                {
                    spec = imported;
                }
            }
        }

        _kind = spec.Kind;
        _hasStoredSecrets = !_isNew && await Secrets.GetAsync(Area, _fileName) is not null;
        _externalOAuth2Proxy = spec.Sso is { UsesOAuth2Proxy: true, Managed: false };

        FromSpec(spec);

        if (_kind == SiteKind.ReverseProxy && _form.SsoProxyUrl.Length == 0)
        {
            _form.SsoProxyUrl = await OAuth2Proxies.NewAddressAsync();
        }
    }

    private void FromSpec(SiteSpec spec)
    {
        _form = new WizardForm
        {
            Name = _form.Name,
            ServerNames = string.Join('\n', spec.ServerNames),
            HttpPort = spec.HttpPort,
            Ipv6 = spec.Ipv6,
            Upstream = spec.Upstream,
            Websockets = spec.Websockets,
            ProxyTimeout = spec.ProxyTimeoutSeconds,
            RootDirectory = spec.RootDirectory,
            SpaFallback = spec.SpaFallback,
            CacheStaticAssets = spec.CacheStaticAssets,
            EnableTls = spec.EnableTls,
            HttpsPort = spec.HttpsPort,
            CertificatePath = spec.CertificatePath,
            CertificateKeyPath = spec.CertificateKeyPath,
            ForceHttps = spec.ForceHttps,
            Http2 = spec.Http2,
            Hsts = spec.Hsts,
            MaxBodySize = spec.MaxBodySize ?? string.Empty,
            DeniedBehavior = spec.DeniedBehavior,
            DeniedUrl = spec.DeniedUrl ?? string.Empty,
            SecurityHeaders = spec.SecurityHeaders,
            BlockCommonExploits = spec.BlockCommonExploits,
            ServeAcmeChallenge = spec.ServeAcmeChallenge,
            ExtraServerDirectives = spec.ExtraServerDirectives ?? string.Empty,
            ExtraLocationDirectives = spec.ExtraLocationDirectives ?? string.Empty,
        };

        if (spec.Sso is { } sso)
        {
            _form.SsoProvider = sso.Provider;
            _form.SsoUrl = sso.UsesOAuth2Proxy ? string.Empty : sso.Url;
            _form.SsoProxyUrl = sso is { UsesOAuth2Proxy: true, Managed: true } ? sso.Url : string.Empty;
            _form.SsoTenantId = sso.TenantId ?? string.Empty;
            _form.SsoIssuerUrl = sso.IssuerUrl ?? string.Empty;
            _form.SsoClientId = sso.ClientId ?? string.Empty;
            _form.SsoEmailDomains = string.Join('\n', sso.EmailDomains);
            _form.SsoAllowedGroups = string.Join('\n', sso.AllowedGroups);
            _form.SsoSkipPaths = string.Join('\n', sso.SkipPaths);
            _form.SsoPassUserHeaders = sso.PassUserHeaders;
        }

        if (spec.FancyIndex is { } options)
        {
            _form.FancyIndexEnabled = true;
            _form.FancyIndexSort = options.DefaultSort;
            _form.FancyIndexCaseSensitive = options.CaseSensitive;
            _form.FancyIndexDirectoriesFirst = options.DirectoriesFirst;
            _form.FancyIndexExactSize = options.ExactSize;
            _form.FancyIndexLocalTime = options.LocalTime;
            _form.FancyIndexShowPath = options.ShowPath;
            _form.FancyIndexShowDotFiles = options.ShowDotFiles;
            _form.FancyIndexHideSymlinks = options.HideSymlinks;
            _form.FancyIndexHideParentDir = options.HideParentDir;
            _form.FancyIndexTimeFormat = options.TimeFormat;
            _form.FancyIndexHeader = options.Header ?? string.Empty;
            _form.FancyIndexFooter = options.Footer ?? string.Empty;
            _form.FancyIndexCssHref = options.CssHref ?? string.Empty;
            _form.FancyIndexIgnore = string.Join('\n', options.Ignore);
        }

        _selectedWhitelists.Clear();

        foreach (string whitelist in spec.Whitelists)
        {
            _selectedWhitelists.Add(whitelist);
        }
    }

    private SiteSpec ToSpec()
    {
        return new SiteSpec
        {
            Kind = _kind,
            ServerNames = ParseNames(_form.ServerNames),
            HttpPort = _form.HttpPort,
            Ipv6 = _form.Ipv6,
            Upstream = _form.Upstream.Trim(),
            Websockets = _form.Websockets,
            ProxyTimeoutSeconds = _form.ProxyTimeout,
            RootDirectory = _form.RootDirectory.Trim(),
            SpaFallback = _form.SpaFallback,
            CacheStaticAssets = _form.CacheStaticAssets,
            EnableTls = _form.EnableTls,
            HttpsPort = _form.HttpsPort,
            CertificatePath = _form.CertificatePath.Trim(),
            CertificateKeyPath = _form.CertificateKeyPath.Trim(),
            ForceHttps = _form.ForceHttps,
            Http2 = _form.Http2,
            Hsts = _form.Hsts,
            MaxBodySize = string.IsNullOrWhiteSpace(_form.MaxBodySize) ? null : _form.MaxBodySize.Trim(),
            SecurityHeaders = _form.SecurityHeaders,
            BlockCommonExploits = _form.BlockCommonExploits,
            Whitelists = _selectedWhitelists.OrderBy((string item) => item, StringComparer.Ordinal).ToList(),
            DeniedBehavior = _form.DeniedBehavior,
            DeniedUrl = _form.DeniedBehavior == DeniedBehavior.Redirect && !string.IsNullOrWhiteSpace(_form.DeniedUrl)
                ? _form.DeniedUrl.Trim()
                : null,
            ServeAcmeChallenge = _form.ServeAcmeChallenge,
            ExtraServerDirectives = string.IsNullOrWhiteSpace(_form.ExtraServerDirectives)
                ? null
                : _form.ExtraServerDirectives,
            ExtraLocationDirectives = string.IsNullOrWhiteSpace(_form.ExtraLocationDirectives)
                ? null
                : _form.ExtraLocationDirectives,
            Sso = _form.SsoProvider != SsoProvider.None && _kind == SiteKind.ReverseProxy
                ? new SsoOptions
                {
                    Provider = _form.SsoProvider,
                    Managed = _form.SsoProvider != SsoProvider.AuthentikOutpost,
                    Url = _form.SsoProvider == SsoProvider.AuthentikOutpost ? _form.SsoUrl.Trim() : _form.SsoProxyUrl,
                    TenantId = NullIfBlank(_form.SsoTenantId),
                    IssuerUrl = NullIfBlank(_form.SsoIssuerUrl),
                    ClientId = NullIfBlank(_form.SsoClientId),
                    EmailDomains = ParseNames(_form.SsoEmailDomains),
                    AllowedGroups = ParseLines(_form.SsoAllowedGroups),
                    SkipPaths = ParseLines(_form.SsoSkipPaths),
                    PassUserHeaders = _form.SsoPassUserHeaders,
                }
                : null,
            FancyIndex = _form.FancyIndexEnabled && _kind == SiteKind.StaticSite
                ? new FancyIndexOptions
                {
                    DefaultSort = _form.FancyIndexSort,
                    CaseSensitive = _form.FancyIndexCaseSensitive,
                    DirectoriesFirst = _form.FancyIndexDirectoriesFirst,
                    ExactSize = _form.FancyIndexExactSize,
                    LocalTime = _form.FancyIndexLocalTime,
                    ShowPath = _form.FancyIndexShowPath,
                    ShowDotFiles = _form.FancyIndexShowDotFiles,
                    HideSymlinks = _form.FancyIndexHideSymlinks,
                    HideParentDir = _form.FancyIndexHideParentDir,
                    TimeFormat = string.IsNullOrWhiteSpace(_form.FancyIndexTimeFormat)
                        ? "%Y-%b-%d %H:%M"
                        : _form.FancyIndexTimeFormat,
                    Header = string.IsNullOrWhiteSpace(_form.FancyIndexHeader)
                        ? null
                        : _form.FancyIndexHeader,
                    Footer = string.IsNullOrWhiteSpace(_form.FancyIndexFooter)
                        ? null
                        : _form.FancyIndexFooter,
                    CssHref = string.IsNullOrWhiteSpace(_form.FancyIndexCssHref)
                        ? null
                        : _form.FancyIndexCssHref,
                    Ignore = ParseNames(_form.FancyIndexIgnore),
                }
                : null,
        };
    }

    private static List<string> ParseNames(string text)
    {
        return text.Split([' ', '\t', '\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries).ToList();
    }

    /// <summary>One value per line. Unlike <see cref="ParseNames"/>, a ; stays in the value so the validator sees it.</summary>
    private static List<string> ParseLines(string text)
    {
        return text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
    }

    private static string? NullIfBlank(string text)
    {
        return string.IsNullOrWhiteSpace(text) ? null : text.Trim();
    }

    /// <summary>The message for a field, once the user has typed something in it or tried to save.</summary>
    private string? ErrorFor(string field, string value)
    {
        if (!_showValidation && string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        return Problems.FirstOrDefault(problem => problem.Field == field)?.Message;
    }

    private void ToggleWhitelist(string name, bool on)
    {
        if (on)
        {
            _selectedWhitelists.Add(name);
        }
        else
        {
            _selectedWhitelists.Remove(name);
        }
    }

    private void FillLetsEncryptPaths()
    {
        if (FirstDomain is { } domain)
        {
            string directory = "/etc/letsencrypt/live/" + domain.TrimStart('*', '.');

            _form.CertificatePath = directory + "/fullchain.pem";
            _form.CertificateKeyPath = directory + "/privkey.pem";
        }
    }

    /// <summary>
    /// Issues a Let's Encrypt certificate for the server names and selects it. Let's Encrypt reads the challenge over
    /// plain HTTP, so a new site is first saved without HTTPS (serving the challenge) and nginx reloaded.
    /// </summary>
    private async Task RequestCertificateAsync()
    {
        _showValidation = true;
        _certificateResult = null;

        List<string> domains = ParseNames(_form.ServerNames).Where((string name) => name != "_").ToList();
        string name = EffectiveName;

        if (domains.Count == 0 || string.IsNullOrWhiteSpace(name))
        {
            _certificateResult = new CertificateOperation(false, "Enter the domain names first, in the Essentials tab.");
            return;
        }

        if (!_isNew && !_form.ServeAcmeChallenge)
        {
            _certificateResult = new CertificateOperation(
                false,
                "Turn on \"Let the Let's Encrypt validation through\" below and save first: Let's Encrypt must be able to read the challenge."
            );
            return;
        }

        _isBusy = true;

        try
        {
            string actor = await User.GetNameAsync();

            if (_isNew)
            {
                SiteSpec httpOnly = ToSpec() with
                {
                    EnableTls = false,
                    CertificatePath = string.Empty,
                    CertificateKeyPath = string.Empty,
                    ServeAcmeChallenge = true,
                };

                ConfigResult saved = await Wizard.SaveAsync(Area, name, httpOnly, reload: true, actor, EnteredSecrets);

                if (!saved.Succeeded)
                {
                    _result = saved;
                    return;
                }

                // From now on the file exists: the next save updates it (the URL is left as it is so the form is not reloaded).
                _isNew = false;
                _form.ServeAcmeChallenge = true;
                _fileName = ConfigNames.Normalize(Area, name) ?? name;
                _status = MetadataStatus.Intact;
            }

            AppSettings settings = await SettingsService.GetAsync();
            string certificateName = CertificateService.DefaultName(domains[0]);

            CertificateOperation issued = await Certificates.IssueAsync(
                new IssueRequest(domains, certificateName, settings.AcmeEmail, Staging: false, DryRun: false),
                actor
            );

            _certificateResult = issued;

            if (!issued.Succeeded)
            {
                return;
            }

            _certificates = (await Catalog.ListAsync()).Certificates.Select(entry => entry.Certificate).ToList();
            SelectCertificate(certificateName);
            _form.EnableTls = true;

            Snackbar.Add($"Certificate {certificateName} issued. Save to turn HTTPS on.", Severity.Success);
        }
        finally
        {
            _isBusy = false;
        }
    }

    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        // The preview tab is generated when it is opened, and again whenever the form changed since.
        if (_tab == PreviewTab && _previewedTab != PreviewTab)
        {
            _previewedTab = PreviewTab;
            _result = null; // an old "nothing was saved" would be misleading once the form has been corrected
            _preview = await Wizard.PreviewAsync(Area, EffectiveName, ToSpec());

            StateHasChanged();
        }
        else if (_tab != PreviewTab)
        {
            _previewedTab = -1;
        }
    }

    private async Task SaveAsync()
    {
        _showValidation = true;

        string name = EffectiveName;

        if (string.IsNullOrWhiteSpace(name))
        {
            _result = new ConfigResult(
                false,
                "Enter a domain name (it also names the file) or a file name."
            );
            return;
        }

        _isBusy = true;

        try
        {
            string actor = await User.GetNameAsync();

            ConfigResult result = await Wizard.SaveAsync(Area, name, ToSpec(), _reload, actor, EnteredSecrets);

            _result = Snackbar.ToastSuccess(result, ConfigNames.Normalize(Area, name) ?? name);

            if (!result.Succeeded)
            {
                return;
            }

            string? normalized = ConfigNames.Normalize(Area, name);

            if (normalized is null)
            {
                return;
            }

            _status = MetadataStatus.Intact;
            _fileName = normalized;
            _form.SsoClientSecret = string.Empty;
            _form.SsoCookieSecret = string.Empty;
            _hasStoredSecrets = await Secrets.GetAsync(Area, normalized) is not null;
            _externalOAuth2Proxy = false;

            if (_isNew)
            {
                _isNew = false;
                _loadedName = normalized;
                Navigation.NavigateTo(Info.WizardUrl(normalized), replace: true);
            }
        }
        finally
        {
            _isBusy = false;
        }
    }

    private sealed class WizardForm
    {
        public string Name { get; set; } = string.Empty;
        public string ServerNames { get; set; } = string.Empty;
        public int HttpPort { get; set; } = 80;
        public bool Ipv6 { get; set; } = true;
        public string Upstream { get; set; } = string.Empty;
        public bool Websockets { get; set; } = true;
        public int? ProxyTimeout { get; set; }
        public string RootDirectory { get; set; } = string.Empty;
        public bool SpaFallback { get; set; }
        public bool CacheStaticAssets { get; set; } = true;
        public bool EnableTls { get; set; }
        public int HttpsPort { get; set; } = 443;
        public string CertificatePath { get; set; } = string.Empty;
        public string CertificateKeyPath { get; set; } = string.Empty;
        public bool ForceHttps { get; set; } = true;
        public bool Http2 { get; set; } = true;
        public bool Hsts { get; set; }
        public string MaxBodySize { get; set; } = string.Empty;
        public DeniedBehavior DeniedBehavior { get; set; } = DeniedBehavior.Forbidden;
        public string DeniedUrl { get; set; } = string.Empty;
        public bool SecurityHeaders { get; set; } = true;
        public bool BlockCommonExploits { get; set; } = true;
        public bool ServeAcmeChallenge { get; set; }
        public string ExtraServerDirectives { get; set; } = string.Empty;
        public string ExtraLocationDirectives { get; set; } = string.Empty;
        public bool FancyIndexEnabled { get; set; }
        public FancyIndexSort FancyIndexSort { get; set; }
        public bool FancyIndexCaseSensitive { get; set; } = true;
        public bool FancyIndexDirectoriesFirst { get; set; } = true;
        public bool FancyIndexExactSize { get; set; } = true;
        public bool FancyIndexLocalTime { get; set; }
        public bool FancyIndexShowPath { get; set; } = true;
        public bool FancyIndexShowDotFiles { get; set; }
        public bool FancyIndexHideSymlinks { get; set; }
        public bool FancyIndexHideParentDir { get; set; }
        public string FancyIndexTimeFormat { get; set; } = "%Y-%b-%d %H:%M";
        public string FancyIndexHeader { get; set; } = string.Empty;
        public string FancyIndexFooter { get; set; } = string.Empty;
        public string FancyIndexCssHref { get; set; } = string.Empty;
        public string FancyIndexIgnore { get; set; } = string.Empty;
        public SsoProvider SsoProvider { get; set; } = SsoProvider.None;
        public string SsoUrl { get; set; } = string.Empty;
        public string SsoProxyUrl { get; set; } = string.Empty;
        public string SsoClientSecret { get; set; } = string.Empty;
        public string SsoCookieSecret { get; set; } = string.Empty;
        public string SsoTenantId { get; set; } = string.Empty;
        public string SsoIssuerUrl { get; set; } = string.Empty;
        public string SsoClientId { get; set; } = string.Empty;
        public string SsoEmailDomains { get; set; } = string.Empty;
        public string SsoAllowedGroups { get; set; } = string.Empty;
        public string SsoSkipPaths { get; set; } = string.Empty;
        public bool SsoPassUserHeaders { get; set; } = true;
    }
}
