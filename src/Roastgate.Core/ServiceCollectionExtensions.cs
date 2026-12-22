using AxiosNet.Extensions.DependencyInjection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Roastgate.Core.AccessLogs;
using Roastgate.Core.Certificates;
using Roastgate.Core.Certificates.Acme;
using Roastgate.Core.Certificates.Acme.Dns;
using Roastgate.Core.Data;
using Roastgate.Core.Data.Interfaces;
using Roastgate.Core.Data.Stores;
using Roastgate.Core.GeoIP;
using Roastgate.Core.Hosting;
using Roastgate.Core.Nginx;
using Roastgate.Core.Nginx.Generation;
using Roastgate.Core.Nginx.Modules;
using Roastgate.Core.Nginx.Npm;
using Roastgate.Core.Nginx.Whitelists;
using Roastgate.Core.Security;
using Roastgate.Core.Settings;
using Roastgate.Core.Setup;
using Roastgate.Core.Sso;
using Roastgate.Core.Updates;

namespace Roastgate.Core;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddRoastgateCore(this IServiceCollection services, RoastgateOptions options)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(options);

        // The path is read from the registered options at resolution time, so tests can swap the options for a temporary directory.
        services.AddDbContextFactory<RoastgateDbContext>((IServiceProvider provider, DbContextOptionsBuilder builder) =>
        {
            RoastgateOptions current = provider.GetRequiredService<RoastgateOptions>();
            Directory.CreateDirectory(current.DataDirectory);
            builder.UseSqlite($"Data Source={current.DatabasePath};Foreign Keys=True");
        });
        
        services.AddSingleton<ISettingsStore, SettingsStore>();
        services.AddSingleton<IAuditLog, AuditLogStore>();
        services.AddSingleton<IAdminAccountStore, AdminAccountStore>();
        services.AddSingleton<IPasskeyStore, PasskeyStore>();
        services.AddSingleton<AppSettingsService>();

        services.AddSingleton<PasswordHasher>(_ => new PasswordHasher());
        services.AddSingleton<ISessionStamp, SessionStamp>();
        services.AddSingleton<AccountService>();
        services.AddSingleton<ITwoFactorService, TwoFactorService>();
        services.AddSingleton<TwoFactorChallenges>();
        services.AddSingleton<PasskeyCeremonies>();
        services.AddSingleton<IPasskeyService, PasskeyService>();
        services.AddSingleton<LoginThrottle>();
        services.AddSingleton<ISetupService, SetupService>();

        services.AddSingleton<IHostExec, HostExec>();
        services.AddSingleton<ILocalExec, LocalExec>();
        services.AddSingleton<NginxProbe>();
        services.AddSingleton<ModuleDirectiveProbe>();
        services.AddSingleton<INginxController, NginxController>();
        services.AddSingleton<IConfigBackupStore, ConfigBackupStore>();
        services.AddSingleton<IConfigStore, ConfigStore>();
        services.AddSingleton<IManagedConfigReader, ManagedConfigReader>();
        services.AddSingleton<IWhitelistUsageScanner, WhitelistUsageScanner>();
        services.AddSingleton<IWhitelistService, WhitelistService>();
        services.AddSingleton<OAuth2ProxySecretStore>();
        services.AddSingleton<OAuth2ProxyManager>();
        services.AddSingleton<ISiteWizardService, SiteWizardService>();
        services.AddSingleton<NpmImportService>();
        services.AddSingleton<ICertificateCatalog, CertificateCatalog>();
        services.AddSingleton<DnsProviderStore>();
        services.AddSingleton<AcmeIssuer>();
        services.AddSingleton<ICertificateService, CertificateService>();
        services.AddSingleton<ICertificateRenewalJob, CertificateRenewalJob>();
        services.AddSingleton<HostDiagnostics>();

        services.AddAxios(_ => { });
        services.AddSingleton<GeoLocator>();
        services.AddSingleton<GeoIpUpdater>();
        services.AddSingleton<AccessLogReader>();
        services.AddSingleton<TrafficMap>();
        services.AddSingleton(provider => new UpdateChecker(
            new HttpClient { Timeout = TimeSpan.FromSeconds(10) },
            provider.GetRequiredService<TimeProvider>()
        ));

        return services;
    }
}
