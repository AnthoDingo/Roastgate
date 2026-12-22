using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Roastgate.Core.Data.Interfaces;
using Roastgate.Core.Nginx;

namespace Roastgate.Core.Sso;

/// <summary>
/// The oauth2-proxy secrets of each site, kept in the settings table and encrypted with ASP.NET Data Protection. They
/// outlive a deleted site, so that restoring it from a backup is enough to get its sign-in back.
/// </summary>
public sealed class OAuth2ProxySecretStore(ISettingsStore settings, IDataProtectionProvider dataProtection)
{
    private const string Key = "sso.secrets";

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly IDataProtector _protector = dataProtection.CreateProtector("Roastgate.OAuth2Proxy.v1");

    /// <summary>The secrets of a site, or null when there are none or they can no longer be decrypted.</summary>
    public async Task<OAuth2ProxySecrets?> GetAsync(
        ConfigArea area,
        string fileName,
        CancellationToken cancellationToken = default
    )
    {
        Dictionary<string, string> entries = await ReadAsync(cancellationToken);

        if (!entries.TryGetValue(EntryKey(area, fileName), out string? value))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<OAuth2ProxySecrets>(_protector.Unprotect(value));
        }
        catch (CryptographicException)
        {
            // The Data Protection keys were lost (a new data volume): the secrets must be entered again.
            return null;
        }
    }

    /// <summary>Stores the secrets of a site, or removes them when <paramref name="secrets"/> is null.</summary>
    public async Task SetAsync(
        ConfigArea area,
        string fileName,
        OAuth2ProxySecrets? secrets,
        CancellationToken cancellationToken = default
    )
    {
        await _gate.WaitAsync(cancellationToken);

        try
        {
            Dictionary<string, string> entries = await ReadAsync(cancellationToken);

            if (secrets is null)
            {
                entries.Remove(EntryKey(area, fileName));
            }
            else
            {
                entries[EntryKey(area, fileName)] = _protector.Protect(JsonSerializer.Serialize(secrets));
            }

            await settings.SetAsync(Key, JsonSerializer.Serialize(entries), cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<Dictionary<string, string>> ReadAsync(CancellationToken cancellationToken)
    {
        string? json = await settings.GetAsync(Key, cancellationToken);

        return string.IsNullOrWhiteSpace(json)
            ? []
            : JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? [];
    }

    private static string EntryKey(ConfigArea area, string fileName)
    {
        return $"{area}/{fileName}";
    }
}
