using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Roastgate.Core.Data.Interfaces;

namespace Roastgate.Core.Certificates.Acme.Dns;

/// <summary>
/// The configured DNS providers, kept in the settings table. Tokens and keys are encrypted with ASP.NET Data
/// Protection (AES-256-CBC + HMAC-SHA256), whose keys are generated and rotated automatically in the data volume.
/// </summary>
public sealed class DnsProviderStore(
    ISettingsStore settings,
    IDataProtectionProvider dataProtection,
    IAuditLog audit,
    TimeProvider timeProvider
)
{
    private const string Key = "dns.providers";
    private const int MaximumNameLength = 100;
    private const int MaximumValueLength = 4096;

    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly IDataProtector _protector = dataProtection.CreateProtector("Roastgate.DnsProviders.v1");

    public async Task<IReadOnlyList<DnsProviderEntry>> ListAsync(CancellationToken cancellationToken = default)
    {
        string? json = await settings.GetAsync(Key, cancellationToken);

        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        return (JsonSerializer.Deserialize<List<DnsProviderEntry>>(json, JsonOptions) ?? [])
            .OrderBy((DnsProviderEntry entry) => entry.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<DnsProviderEntry?> GetAsync(Guid id, CancellationToken cancellationToken = default)
    {
        return (await ListAsync(cancellationToken)).FirstOrDefault((DnsProviderEntry entry) => entry.Id == id);
    }

    /// <summary>
    /// Creates (<paramref name="id"/> null) or updates a provider. A secret left empty keeps the stored one.
    /// Returns an error message, or null.
    /// </summary>
    public async Task<string?> SaveAsync(
        Guid? id,
        string name,
        DnsProviderKind kind,
        IReadOnlyDictionary<string, string?> values,
        string actor,
        CancellationToken cancellationToken = default
    )
    {
        name = name.Trim();

        if (name.Length == 0 || name.Length > MaximumNameLength)
        {
            return "Enter a name (at most 100 characters).";
        }

        await Gate.WaitAsync(cancellationToken);

        try
        {
            List<DnsProviderEntry> entries = (await ListAsync(cancellationToken)).ToList();
            DnsProviderEntry? existing = id is null ? null : entries.FirstOrDefault((DnsProviderEntry entry) => entry.Id == id);

            if (id is not null && existing is null)
            {
                return "This DNS provider no longer exists.";
            }

            if (entries.Any((DnsProviderEntry entry) => entry.Id != id && string.Equals(entry.Name, name, StringComparison.OrdinalIgnoreCase)))
            {
                return $"A DNS provider is already named {name}.";
            }

            // The stored secrets are reused only while the kind stays the same.
            Dictionary<string, string> oldSecrets = existing is not null && existing.Kind == kind
                ? Unprotect(existing.ProtectedSecrets)
                : [];

            Dictionary<string, string> plain = [];
            Dictionary<string, string> secrets = [];

            foreach (DnsProviderField field in DnsProviderFields.For(kind))
            {
                string? value = values.TryGetValue(field.Key, out string? given) ? given?.Trim() : null;

                if (string.IsNullOrEmpty(value) && field.Secret && oldSecrets.TryGetValue(field.Key, out string? kept))
                {
                    value = kept;
                }

                if (string.IsNullOrEmpty(value))
                {
                    value = field.Default;
                }

                if (string.IsNullOrEmpty(value))
                {
                    return $"{field.Label} is required.";
                }

                if (value.Length > MaximumValueLength)
                {
                    return $"{field.Label} is too long.";
                }

                (field.Secret ? secrets : plain)[field.Key] = value;
            }

            DnsProviderEntry saved = new()
            {
                Id = existing?.Id ?? Guid.NewGuid(),
                Name = name,
                Kind = kind,
                Settings = plain,
                ProtectedSecrets = _protector.Protect(JsonSerializer.Serialize(secrets, JsonOptions)),
                UpdatedAt = timeProvider.GetUtcNow(),
            };

            entries.RemoveAll((DnsProviderEntry entry) => entry.Id == saved.Id);
            entries.Add(saved);

            await settings.SetAsync(Key, JsonSerializer.Serialize(entries, JsonOptions), cancellationToken);
            await audit.WriteAsync(actor, existing is null ? "dns.create" : "dns.update", name, true, kind.ToString(), cancellationToken);

            return null;
        }
        finally
        {
            Gate.Release();
        }
    }

    public async Task<bool> DeleteAsync(Guid id, string actor, CancellationToken cancellationToken = default)
    {
        await Gate.WaitAsync(cancellationToken);

        try
        {
            List<DnsProviderEntry> entries = (await ListAsync(cancellationToken)).ToList();
            DnsProviderEntry? entry = entries.FirstOrDefault((DnsProviderEntry item) => item.Id == id);

            if (entry is null)
            {
                return false;
            }

            entries.Remove(entry);
            await settings.SetAsync(Key, JsonSerializer.Serialize(entries, JsonOptions), cancellationToken);
            await audit.WriteAsync(actor, "dns.delete", entry.Name, true, null, cancellationToken);

            return true;
        }
        finally
        {
            Gate.Release();
        }
    }

    /// <summary>A client for each configured provider, its secrets decrypted. Unreadable entries are skipped.</summary>
    public async Task<IReadOnlyList<IDnsProvider>> CreateProvidersAsync(HttpClient http, CancellationToken cancellationToken = default)
    {
        List<IDnsProvider> providers = [];

        foreach (DnsProviderEntry entry in await ListAsync(cancellationToken))
        {
            Dictionary<string, string> values = new(entry.Settings);

            foreach (KeyValuePair<string, string> secret in Unprotect(entry.ProtectedSecrets))
            {
                values[secret.Key] = secret.Value;
            }

            if (DnsProviderFields.For(entry.Kind).All((DnsProviderField field) => values.ContainsKey(field.Key)))
            {
                providers.Add(DnsProviders.Create(entry.Kind, values, http));
            }
        }

        return providers;
    }

    private Dictionary<string, string> Unprotect(string protectedSecrets)
    {
        if (string.IsNullOrEmpty(protectedSecrets))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<Dictionary<string, string>>(_protector.Unprotect(protectedSecrets), JsonOptions) ?? [];
        }
        catch (CryptographicException)
        {
            // The Data Protection keys were lost (a new data volume): the secrets must be entered again.
            return [];
        }
    }
}
