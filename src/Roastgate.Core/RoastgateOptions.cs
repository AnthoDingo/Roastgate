namespace Roastgate.Core;

/// <summary>Process-level configuration, read once from <c>ROASTGATE_*</c> environment variables.</summary>
public sealed class RoastgateOptions
{
    public const string DataDirectoryVariable = "ROASTGATE_DATA_DIR";
    public const string HostExecVariable = "ROASTGATE_HOST_EXEC";
    public const string SetupTokenVariable = "ROASTGATE_SETUP_TOKEN";
    public const string SecureCookiesVariable = "ROASTGATE_SECURE_COOKIES";
    public const string TrustForwardedHeadersVariable = "ROASTGATE_TRUST_FORWARDED_HEADERS";
    private const string GeoIpAutoUpdateVariable = "ROASTGATE_GEOIP_AUTO_UPDATE";
    private const string NginxLogDirVariable = "ROASTGATE_NGINX_LOG_DIR";
    private const string NpmDirVariable = "ROASTGATE_NPM_DIR";
    private const string NpmLetsEncryptDirVariable = "ROASTGATE_NPM_LETSENCRYPT_DIR";

    /// <summary>Directory holding <c>roastgate.db</c>.</summary>
    public string DataDirectory { get; set; } = OperatingSystem.IsWindows()
        ? Path.Combine(AppContext.BaseDirectory, "data")
        : "/data";

    /// <summary>Directory holding nginx log files.</summary>
    public string NginxLogDirectory { get; set; } = "/var/log/nginx";

    /// <summary>Nginx Proxy Manager's data directory (holding <c>database.sqlite</c>), for the import.</summary>
    public string NpmDirectory { get; set; } = "/npm";

    /// <summary>Nginx Proxy Manager's Let's Encrypt directory, whose certificates the import copies.</summary>
    public string NpmLetsEncryptDirectory { get; set; } = "/npm-letsencrypt";

    /// <summary>
    /// Path pointing to dbip-city-lite.mmdb
    /// </summary>
    public string GeoIpDatabasePath => Path.Combine(DataDirectory, "dbip-city-lite.mmdb");

    public bool AutoUpdateEnabled { get; set; } = IsTrue(Environment.GetEnvironmentVariable(GeoIpAutoUpdateVariable));

    public HostExecMode HostExecMode { get; set; } = OperatingSystem.IsWindows()
        ? HostExecMode.Direct
        : HostExecMode.Nsenter;

    /// <summary>
    /// Fixed setup token. When null, a random one is generated at each start and printed in the logs.
    /// </summary>
    public string? SetupToken { get; set; }

    /// <summary>Mark the auth cookie as Secure. Enable it when users reach Roastgate through HTTPS.</summary>
    public bool SecureCookies { get; set; }

    /// <summary>
    /// Honour X-Forwarded-For and X-Forwarded-Proto from any sender. Only enable it behind a trusted reverse proxy.
    /// </summary>
    public bool TrustForwardedHeaders { get; set; }

    public string DatabasePath => Path.Combine(DataDirectory, "roastgate.db");

    public static RoastgateOptions FromEnvironment()
    {
        RoastgateOptions options = new();

        string? dataDirectory = Environment.GetEnvironmentVariable(DataDirectoryVariable);

        if (!string.IsNullOrWhiteSpace(dataDirectory))
        {
            options.DataDirectory = dataDirectory;
        }
        
        string? nginxLogDirectory = Environment.GetEnvironmentVariable(NginxLogDirVariable);

        if (!string.IsNullOrWhiteSpace(nginxLogDirectory))
        {
            options.NginxLogDirectory = nginxLogDirectory;
        }

        string? npmDirectory = Environment.GetEnvironmentVariable(NpmDirVariable);

        if (!string.IsNullOrWhiteSpace(npmDirectory))
        {
            options.NpmDirectory = npmDirectory;
        }

        string? npmLetsEncryptDirectory = Environment.GetEnvironmentVariable(NpmLetsEncryptDirVariable);

        if (!string.IsNullOrWhiteSpace(npmLetsEncryptDirectory))
        {
            options.NpmLetsEncryptDirectory = npmLetsEncryptDirectory;
        }

        string? hostExec = Environment.GetEnvironmentVariable(HostExecVariable);

        if (!string.IsNullOrWhiteSpace(hostExec))
        {
            if (!Enum.TryParse(hostExec, ignoreCase: true, out HostExecMode mode))
            {
                throw new InvalidOperationException(
                    $"{HostExecVariable} must be 'nsenter' or 'direct', got '{hostExec}'."
                );
            }

            options.HostExecMode = mode;
        }

        string? setupToken = Environment.GetEnvironmentVariable(SetupTokenVariable);

        options.SetupToken = string.IsNullOrWhiteSpace(setupToken) ? null : setupToken.Trim();
        options.SecureCookies = IsTrue(Environment.GetEnvironmentVariable(SecureCookiesVariable));
        options.TrustForwardedHeaders = IsTrue(Environment.GetEnvironmentVariable(TrustForwardedHeadersVariable));

        return options;
    }

    private static bool IsTrue(string? value)
    {
        return string.Equals(value, "true", StringComparison.OrdinalIgnoreCase) || value == "1";
    }
}
