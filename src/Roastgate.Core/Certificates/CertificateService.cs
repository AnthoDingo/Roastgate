using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Roastgate.Core.Certificates.Acme;
using Roastgate.Core.Data.Interfaces;
using Roastgate.Core.Hosting;
using Roastgate.Core.Nginx;
using Roastgate.Core.Settings;

namespace Roastgate.Core.Certificates;

/// <summary>
/// Drives certbot, the embedded one (run inside the container, on the shared <c>/etc/letsencrypt</c>) or the one on the host,
/// or the built-in ACME client (<see cref="AcmeIssuer"/>).
/// Arguments are built here from validated values only, and never go through a shell.
/// </summary>
public sealed partial class CertificateService(
    AppSettingsService settingsService,
    RoastgateOptions options,
    IHostExec hostExec,
    ILocalExec localExec,
    ICertificateCatalog catalog,
    IConfigStore store,
    IAuditLog audit,
    AcmeIssuer acme
) : ICertificateService
{
    public static readonly TimeSpan CertbotTimeout = TimeSpan.FromMinutes(5);

    private const int MaximumDomains = 20;
    private const int MaximumAuditDetailLength = 2000;

    /// <summary>The built-in client renews a certificate when it expires within this delay (certbot's default).</summary>
    private static readonly TimeSpan RenewBefore = TimeSpan.FromDays(30);

    private static readonly SemaphoreSlim Gate = new(1, 1);

    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\z")]
    private static partial Regex DomainPattern();

    [GeneratedRegex(@"^[a-z0-9][a-z0-9._-]{0,60}\z")]
    private static partial Regex CertificateNamePattern();

    [GeneratedRegex(@"^[^@\s]+@[^@\s]+\.[^@\s]+\z")]
    private static partial Regex EmailPattern();

    public async Task<CertificateOperation> IssueAsync(
        IssueRequest request,
        string actor,
        CancellationToken cancellationToken = default
    )
    {
        AppSettings settings = await settingsService.GetAsync(cancellationToken);

        string? problem = ValidateIssue(
            request,
            settings,
            wildcards: settings.CertbotMode == CertbotMode.Builtin && await acme.SupportsWildcardsAsync(cancellationToken)
        );

        if (problem is not null)
        {
            return new CertificateOperation(false, problem);
        }

        string name = (request.CertName?.Trim()).NullIfEmpty() ?? DefaultName(request.Domains[0]);

        List<string> arguments =
        [
            "certonly", "--webroot", "-w", settings.AcmeWebroot,
            "--cert-name", name,
            "--non-interactive", "--agree-tos", "--no-eff-email", "--expand",
            "--preferred-challenges", "http",
        ];

        foreach (string domain in request.Domains)
        {
            arguments.Add("-d");
            arguments.Add(domain.ToLowerInvariant());
        }

        if (string.IsNullOrWhiteSpace(request.Email))
        {
            arguments.Add("--register-unsafely-without-email");
        }
        else
        {
            arguments.Add("--email");
            arguments.Add(request.Email.Trim());
        }

        if (request.Staging)
        {
            arguments.Add("--staging");
        }

        if (request.DryRun)
        {
            arguments.Add("--dry-run");
        }

        await Gate.WaitAsync(cancellationToken);

        try
        {
            HostCommandResult result = settings.CertbotMode == CertbotMode.Builtin
                ? await IssueBuiltinAsync(
                    new AcmeCertificateRecord(
                        name,
                        request.Domains.Select((string domain) => domain.ToLowerInvariant()).ToList(),
                        request.Staging,
                        (request.Email?.Trim()).NullIfEmpty()
                    ),
                    request.DryRun,
                    settings,
                    cancellationToken
                )
                : await RunCertbotAsync(settings, arguments, cancellationToken);

            string action = request.DryRun ? "certbot.dry-run" : "certbot.issue";

            await audit.WriteAsync(actor, action, name, result.Succeeded, Truncate(result.CombinedOutput),
                cancellationToken);

            if (!result.Succeeded)
            {
                return new CertificateOperation(false,
                    "The certificate could not be issued. The output below says why.", result.CombinedOutput);
            }

            string message = request.DryRun
                ? "The dry run succeeded: Let's Encrypt can validate your domains. Nothing was issued."
                : $"The certificate {name} was issued.";

            return new CertificateOperation(true, message, result.CombinedOutput);
        }
        finally
        {
            Gate.Release();
        }
    }

    public async Task<CertificateOperation> RenewAsync(
        string? name,
        bool force,
        string actor,
        CancellationToken cancellationToken = default
    )
    {
        AppSettings settings = await settingsService.GetAsync(cancellationToken);

        if (settings.CertbotMode == CertbotMode.Disabled)
        {
            return new CertificateOperation(false, "Certificate management is disabled in the settings.");
        }

        if (name is not null && !CertificateNamePattern().IsMatch(name))
        {
            return new CertificateOperation(false, "That is not a valid certificate name.");
        }

        await Gate.WaitAsync(cancellationToken);

        try
        {
            Dictionary<string, DateTimeOffset> before = await SnapshotAsync(cancellationToken);

            if (name is not null && !before.ContainsKey(name))
            {
                return new CertificateOperation(false, $"There is no certificate named {name}.");
            }

            List<string> arguments = ["renew", "--non-interactive"];

            if (name is not null)
            {
                arguments.Add("--cert-name");
                arguments.Add(name);
            }

            if (force)
            {
                arguments.Add("--force-renewal");
            }

            HostCommandResult result = settings.CertbotMode == CertbotMode.Builtin
                ? await RenewBuiltinAsync(name, force, before, settings, cancellationToken)
                : await RunCertbotAsync(settings, arguments, cancellationToken);

            Dictionary<string, DateTimeOffset> after = await SnapshotAsync(cancellationToken);

            List<string> renewed = after
                .Where((KeyValuePair<string, DateTimeOffset> pair) =>
                    !before.TryGetValue(pair.Key, out DateTimeOffset previous) || previous != pair.Value)
                .Select((KeyValuePair<string, DateTimeOffset> pair) => pair.Key)
                .Order()
                .ToList();

            string target = name ?? "all";

            if (!result.Succeeded && renewed.Count == 0)
            {
                await audit.WriteAsync(
                    actor,
                    "certbot.renew",
                    target,
                    false,
                    Truncate(result.CombinedOutput),
                    cancellationToken
                );

                return new CertificateOperation(
                    false,
                    "Roastgate could not renew the certificates. The output below says why.",
                    result.CombinedOutput
                );
            }

            if (renewed.Count == 0)
            {
                return new CertificateOperation(
                    true,
                    "Nothing to renew yet: no certificate is close enough to its expiry.",
                    result.CombinedOutput
                );
            }

            // nginx keeps serving the old certificate until it is reloaded.
            ConfigResult reload = await store.ReloadNginxAsync(actor, cancellationToken);

            await audit.WriteAsync(
                actor,
                "certbot.renew",
                string.Join(", ", renewed),
                result.Succeeded && reload.Succeeded,
                Truncate(result.CombinedOutput),
                cancellationToken
            );

            string summary = $"Renewed {string.Join(", ", renewed)}.";

            if (!reload.Succeeded)
            {
                return new CertificateOperation(
                    false,
                    summary + " nginx could not be reloaded, so it still serves the old certificate: " + reload.Message,
                    result.CombinedOutput
                );
            }

            return new CertificateOperation(
                result.Succeeded,
                summary + " nginx was reloaded.",
                result.CombinedOutput,
                NginxReloaded: true
            );
        }
        finally
        {
            Gate.Release();
        }
    }

    public async Task<CertificateOperation> DeleteAsync(
        string name,
        string actor,
        CancellationToken cancellationToken = default
    )
    {
        AppSettings settings = await settingsService.GetAsync(cancellationToken);

        if (settings.CertbotMode == CertbotMode.Disabled)
        {
            return new CertificateOperation(false, "Certificate management is disabled in the settings.");
        }

        CertificateListing listing = await catalog.ListAsync(cancellationToken);
        CertificateEntry? entry = listing.Certificates
            .FirstOrDefault((CertificateEntry item) => item.Certificate.Name == name);

        if (entry is null)
        {
            return new CertificateOperation(false, $"There is no certificate named {name}.");
        }

        if (entry.Usage.Count > 0)
        {
            string users = string.Join(", ", entry.Usage.Select((CertificateUsage usage) => usage.FileName).Distinct());

            return new CertificateOperation(
                false,
                $"{name} is still used by {users}. Change those configs first."
            );
        }

        await Gate.WaitAsync(cancellationToken);

        try
        {
            if (settings.CertbotMode == CertbotMode.Builtin && acme.Manages(name))
            {
                acme.Delete(name, settings.LetsEncryptDirectory);
                await audit.WriteAsync(actor, "certbot.delete", name, true, null, cancellationToken);

                return new CertificateOperation(true, $"The certificate {name} was deleted.");
            }

            HostCommandResult result = await RunCertbotAsync(
                settings,
                ["delete", "--cert-name", name, "--non-interactive"],
                cancellationToken
            );

            await audit.WriteAsync(
                actor,
                "certbot.delete",
                name,
                result.Succeeded,
                Truncate(result.CombinedOutput),
                cancellationToken
            );

            return result.Succeeded
                ? new CertificateOperation(
                    true,
                    $"The certificate {name} was deleted.",
                    result.CombinedOutput
                )
                : new CertificateOperation(
                    false,
                    "certbot could not delete the certificate.",
                    result.CombinedOutput
                );
        }
        finally
        {
            Gate.Release();
        }
    }

    /// <summary>The first domain, lowercased; a leading *. becomes wildcard. (no * in directory names).</summary>
    public static string DefaultName(string domain)
    {
        string lower = domain.ToLowerInvariant();

        return lower.StartsWith("*.", StringComparison.Ordinal) ? "wildcard." + lower[2..] : lower;
    }

    internal static string? ValidateIssue(IssueRequest request, AppSettings settings, bool wildcards = false)
    {
        if (settings.CertbotMode == CertbotMode.Disabled)
        {
            return "Certificate management is disabled in the settings.";
        }

        if (request.Domains.Count == 0)
        {
            return "Enter at least one domain name.";
        }

        if (request.Domains.Count > MaximumDomains)
        {
            return $"At most {MaximumDomains} domain names are allowed.";
        }

        foreach (string domain in request.Domains)
        {
            if (domain.Contains('*', StringComparison.Ordinal) && !wildcards)
            {
                return
                    "Wildcard certificates need a DNS challenge: choose the built-in ACME client in the settings and add a DNS provider (Cloudflare, OVHcloud or Gandi) in Certificates > DNS providers.";
            }

            // Only a leading "*." is a wildcard; any other * is refused by the pattern below.
            string bare = domain.StartsWith("*.", StringComparison.Ordinal) ? domain[2..] : domain;

            if (domain.Length > 253 || !DomainPattern().IsMatch(bare))
            {
                return $"\"{domain}\" is not a valid public domain name.";
            }
        }

        if (
            request.Domains.Select((string domain) => domain.ToLowerInvariant()).Distinct().Count() !=
            request.Domains.Count
        )
        {
            return "A domain name is listed twice.";
        }

        if (
            !string.IsNullOrWhiteSpace(request.CertName)
            && !CertificateNamePattern().IsMatch(request.CertName.Trim())
        )
        {
            return "The certificate name may only contain lowercase letters, digits, dots, hyphens and underscores.";
        }

        if (!string.IsNullOrWhiteSpace(request.Email) && !EmailPattern().IsMatch(request.Email.Trim()))
        {
            return "The e-mail address is not valid.";
        }

        // Created when missing: with the embedded nginx (or without the compose bind) nothing else creates it.
        try
        {
            Directory.CreateDirectory(settings.AcmeWebroot);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // Reported just below.
        }

        if (!Directory.Exists(settings.AcmeWebroot))
        {
            return
                $"The ACME webroot {settings.AcmeWebroot} does not exist or is not visible to Roastgate. Let's Encrypt validates your domains by reading files from it.";
        }

        return null;
    }

    /// <summary>One issuance with the built-in client, reported like a certbot run.</summary>
    private async Task<HostCommandResult> IssueBuiltinAsync(
        AcmeCertificateRecord record,
        bool dryRun,
        AppSettings settings,
        CancellationToken cancellationToken
    )
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(CertbotTimeout);

        try
        {
            string log = await acme.IssueAsync(
                record,
                settings.LetsEncryptDirectory,
                settings.AcmeWebroot,
                dryRun,
                timeout.Token
            );

            return new HostCommandResult(0, log, string.Empty, false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new HostCommandResult(1, string.Empty, "Let's Encrypt did not finish the validation in time.", true);
        }
        catch (Exception exception) when (
            exception is AcmeException or HttpRequestException or IOException or UnauthorizedAccessException
                or CryptographicException
        )
        {
            return new HostCommandResult(1, string.Empty, exception.Message, false);
        }
    }

    /// <summary>Renews the certificates the built-in client issued, when due (or all with <paramref name="force"/>).</summary>
    private async Task<HostCommandResult> RenewBuiltinAsync(
        string? name,
        bool force,
        Dictionary<string, DateTimeOffset> before,
        AppSettings settings,
        CancellationToken cancellationToken
    )
    {
        if (name is not null && !acme.Manages(name))
        {
            return new HostCommandResult(1, string.Empty, $"{name} was not issued by the built-in ACME client.", false);
        }

        List<string> output = [];
        List<string> errors = [];

        foreach (AcmeCertificateRecord record in acme.ListRecords())
        {
            if (name is not null && record.Name != name)
            {
                continue;
            }

            if (
                !force
                && before.TryGetValue(record.Name, out DateTimeOffset notAfter)
                && notAfter - DateTimeOffset.UtcNow > RenewBefore
            )
            {
                output.Add($"{record.Name}: not due yet (expires {notAfter:yyyy-MM-dd}).");
                continue;
            }

            HostCommandResult result = await IssueBuiltinAsync(record, dryRun: false, settings, cancellationToken);

            if (result.Succeeded)
            {
                output.Add($"{record.Name}: renewed.");
            }
            else
            {
                errors.Add($"{record.Name}: {result.StandardError}");
            }
        }

        return new HostCommandResult(
            errors.Count == 0 ? 0 : 1,
            string.Join(Environment.NewLine, output),
            string.Join(Environment.NewLine, errors),
            false
        );
    }

    private Task<HostCommandResult> RunCertbotAsync(
        AppSettings settings,
        List<string> arguments,
        CancellationToken cancellationToken
    )
    {
        if (settings.CertbotMode == CertbotMode.Host)
        {
            return hostExec.RunAsync("certbot", arguments, CertbotTimeout, cancellationToken);
        }

        // The embedded certbot keeps its certificates where nginx reads them and its scratch files in the data volume.
        arguments.AddRange(
        [
            "--config-dir", settings.LetsEncryptDirectory,
            "--work-dir", Path.Combine(options.DataDirectory, "certbot", "work"),
            "--logs-dir", Path.Combine(options.DataDirectory, "certbot", "logs"),
        ]);

        return localExec.RunAsync("certbot", arguments, CertbotTimeout, cancellationToken);
    }

    private async Task<Dictionary<string, DateTimeOffset>> SnapshotAsync(CancellationToken cancellationToken)
    {
        CertificateListing listing = await catalog.ListAsync(cancellationToken);

        return listing.Certificates.ToDictionary(
            (CertificateEntry entry) => entry.Certificate.Name,
            (CertificateEntry entry) => entry.Certificate.NotAfter
        );
    }

    private static string? Truncate(string? text)
    {
        return text is not null && text.Length > MaximumAuditDetailLength
            ? text[..MaximumAuditDetailLength] + "..."
            : text;
    }
}
