using System.Text.Json;
using Microsoft.Data.Sqlite;
using Roastgate.Core.Nginx.Generation;
using Roastgate.Core.Settings;

namespace Roastgate.Core.Nginx.Npm;

/// <summary>
/// Reads the proxy hosts of an Nginx Proxy Manager data directory (its SQLite database, mounted read-only) and imports
/// them as reverse proxies through the wizard.
/// </summary>
public sealed class NpmImportService(
    RoastgateOptions options,
    AppSettingsService settingsService,
    ISiteWizardService wizard,
    IConfigStore store
)
{
    private const string Query = """
        SELECT p.id, p.domain_names, p.forward_scheme, p.forward_host, p.forward_port, p.access_list_id,
               p.certificate_id, c.provider, p.ssl_forced, p.caching_enabled, p.block_exploits, p.advanced_config,
               p.allow_websocket_upgrade, p.http2_support, p.enabled, p.locations, p.hsts_enabled, p.hsts_subdomains,
               c.domain_names
        FROM proxy_host p
        LEFT JOIN certificate c ON c.id = p.certificate_id AND c.is_deleted = 0
        WHERE p.is_deleted = 0
        ORDER BY p.id
        """;

    public string DatabasePath => Path.Combine(options.NpmDirectory, "database.sqlite");

    /// <summary>The proxy hosts and what they become. Null when the NPM database is not mounted.</summary>
    public async Task<IReadOnlyList<NpmImportCandidate>?> ListAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(DatabasePath))
        {
            return null;
        }

        IReadOnlyList<NpmProxyHost> hosts = await ReadHostsAsync(cancellationToken);
        SiteSpec baseSpec = await wizard.NewSpecAsync(ConfigArea.ReverseProxies, cancellationToken);
        AppSettings settings = await settingsService.GetAsync(cancellationToken);
        List<NpmImportCandidate> candidates = [];

        foreach (NpmProxyHost host in hosts)
        {
            string fileName = NpmMapper.FileName(host);
            bool exists = await store.ReadAsync(ConfigArea.ReverseProxies, fileName, cancellationToken) is not null;

            candidates.Add(
                new NpmImportCandidate(
                    host,
                    fileName,
                    NpmMapper.Map(host, baseSpec, settings.LetsEncryptDirectory),
                    exists
                )
            );
        }

        return candidates;
    }

    /// <summary>
    /// Copies the certificate, then saves one candidate without reloading nginx (reload once after the batch).
    /// </summary>
    public async Task<ConfigResult> ImportAsync(
        NpmImportCandidate candidate,
        string actor,
        CancellationToken cancellationToken = default
    )
    {
        if (!candidate.CanImport)
        {
            return new ConfigResult(false, "This proxy host cannot be imported.");
        }

        if (candidate.Host.CertificateId > 0)
        {
            AppSettings settings = await settingsService.GetAsync(cancellationToken);

            string? problem = await NpmCertificateImporter.ImportAsync(
                candidate.Host,
                NpmMapper.CertificateName(candidate.Host),
                options.NpmDirectory,
                options.NpmLetsEncryptDirectory,
                settings.LetsEncryptDirectory,
                settings.AcmeWebroot,
                cancellationToken
            );

            if (problem is not null)
            {
                return new ConfigResult(false, problem);
            }
        }

        ConfigResult result = await wizard.SaveAsync(
            ConfigArea.ReverseProxies,
            candidate.FileName,
            candidate.Result.Spec!,
            reload: false,
            actor,
            cancellationToken: cancellationToken
        );

        if (result.Succeeded && !candidate.Host.Enabled)
        {
            result = await store.SetEnabledAsync(
                ConfigArea.ReverseProxies,
                candidate.FileName,
                enabled: false,
                reload: false,
                actor,
                cancellationToken
            );
        }

        return result;
    }

    private async Task<IReadOnlyList<NpmProxyHost>> ReadHostsAsync(CancellationToken cancellationToken)
    {
        SqliteConnectionStringBuilder builder = new()
        {
            DataSource = DatabasePath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false,
        };

        await using SqliteConnection connection = new(builder.ToString());
        await connection.OpenAsync(cancellationToken);

        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = Query;

        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        List<NpmProxyHost> hosts = [];

        while (await reader.ReadAsync(cancellationToken))
        {
            hosts.Add(
                new NpmProxyHost
                {
                    Id = reader.GetInt64(0),
                    DomainNames = ParseDomains(reader.IsDBNull(1) ? null : reader.GetString(1)),
                    ForwardScheme = reader.IsDBNull(2) ? "http" : reader.GetString(2),
                    ForwardHost = reader.IsDBNull(3) ? string.Empty : reader.GetString(3),
                    ForwardPort = reader.IsDBNull(4) ? 80 : reader.GetInt32(4),
                    AccessListId = reader.IsDBNull(5) ? 0 : reader.GetInt64(5),
                    CertificateId = reader.IsDBNull(6) ? 0 : reader.GetInt64(6),
                    CertificateProvider = reader.IsDBNull(7) ? null : reader.GetString(7),
                    SslForced = GetBool(reader, 8),
                    CachingEnabled = GetBool(reader, 9),
                    BlockExploits = GetBool(reader, 10),
                    AdvancedConfig = reader.IsDBNull(11) ? null : reader.GetString(11),
                    AllowWebsocketUpgrade = GetBool(reader, 12),
                    Http2Support = GetBool(reader, 13),
                    Enabled = reader.IsDBNull(14) || GetBool(reader, 14),
                    Locations = reader.IsDBNull(15) ? null : reader.GetString(15),
                    HstsEnabled = GetBool(reader, 16),
                    HstsSubdomains = GetBool(reader, 17),
                    CertificateDomains = ParseDomains(reader.IsDBNull(18) ? null : reader.GetString(18)),
                }
            );
        }

        return hosts;
    }

    private static bool GetBool(SqliteDataReader reader, int ordinal)
    {
        return !reader.IsDBNull(ordinal) && reader.GetInt64(ordinal) != 0;
    }

    private static IReadOnlyList<string> ParseDomains(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<string>>(json) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }
}
