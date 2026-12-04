using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Roastgate.Core.Certificates.Acme.Dns;

namespace Roastgate.Core.Certificates.Acme;

/// <summary>
/// Issues certificates with the built-in ACME client. The HTTP-01 answers are written to the ACME webroot that nginx
/// already serves, and the certificates land in <c>live/&lt;name&gt;/</c> like certbot's, so the catalog and the
/// configs see no difference. The account keys and what is needed to renew are kept in the data volume.
/// </summary>
public sealed partial class AcmeIssuer(RoastgateOptions options, DnsProviderStore dnsProviders)
{
    public const string ProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory";
    public const string StagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory";

    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(2);
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    // Tokens come from the ACME server and become file names: refuse anything but base64url.
    [GeneratedRegex(@"^[A-Za-z0-9_-]{1,256}\z")]
    private static partial Regex TokenPattern();

    private static readonly TimeSpan DnsPropagationTimeout = TimeSpan.FromMinutes(3);
    private static readonly TimeSpan DnsPropagationPoll = TimeSpan.FromSeconds(5);

    /// <summary>At least one DNS provider is configured: wildcard names can be validated (DNS-01).</summary>
    public async Task<bool> SupportsWildcardsAsync(CancellationToken cancellationToken = default)
    {
        return (await dnsProviders.ListAsync(cancellationToken)).Count > 0;
    }

    private string Root => Path.Combine(options.DataDirectory, "acme");

    private string RecordsDirectory => Path.Combine(Root, "certificates");

    /// <summary>The certificates this client issued, which it renews.</summary>
    public IReadOnlyList<AcmeCertificateRecord> ListRecords()
    {
        if (!Directory.Exists(RecordsDirectory))
        {
            return [];
        }

        List<AcmeCertificateRecord> records = [];

        foreach (string file in Directory.EnumerateFiles(RecordsDirectory, "*.json"))
        {
            try
            {
                AcmeCertificateRecord? record = JsonSerializer.Deserialize<AcmeCertificateRecord>(
                    File.ReadAllText(file),
                    JsonOptions
                );

                if (record is not null)
                {
                    records.Add(record);
                }
            }
            catch (JsonException)
            {
                // A damaged record is skipped: the certificate stays listed, it is just not renewed.
            }
        }

        return records.OrderBy((AcmeCertificateRecord record) => record.Name, StringComparer.Ordinal).ToList();
    }

    public bool Manages(string name)
    {
        return File.Exists(RecordPath(name));
    }

    /// <summary>Removes the certificate files and the renewal record.</summary>
    public void Delete(string name, string letsEncryptDirectory)
    {
        string live = Path.Combine(letsEncryptDirectory, "live", name);

        if (Directory.Exists(live))
        {
            Directory.Delete(live, recursive: true);
        }

        File.Delete(RecordPath(name));
    }

    /// <summary>
    /// Runs a whole issuance. With <paramref name="dryRun"/> the order goes to the staging server and nothing is
    /// kept. Returns the progress log; throws <see cref="AcmeException"/> (or a network error) on failure.
    /// </summary>
    public async Task<string> IssueAsync(
        AcmeCertificateRecord record,
        string letsEncryptDirectory,
        string acmeWebroot,
        bool dryRun,
        CancellationToken cancellationToken
    )
    {
        string live = Path.Combine(letsEncryptDirectory, "live", record.Name);

        if (!dryRun && Directory.Exists(live) && !Manages(record.Name))
        {
            throw new AcmeException(
                $"A certificate named {record.Name} already exists and is managed by certbot. Pick another name."
            );
        }

        List<string> log = [];
        bool staging = record.Staging || dryRun;
        string directoryUrl = staging ? StagingDirectory : ProductionDirectory;

        using ECDsa accountKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        AcmeAccount? account = LoadAccount(staging);

        if (account is not null)
        {
            accountKey.ImportFromPem(account.PrivateKeyPem);
        }

        AcmeClient client = new(Http, directoryUrl, accountKey, account?.AccountUrl);

        if (account is null)
        {
            log.Add("Creating the Let's Encrypt account...");
            string accountUrl = await client.RegisterAccountAsync(record.Email, cancellationToken);
            SaveAccount(staging, new AcmeAccount(directoryUrl, accountUrl, accountKey.ExportPkcs8PrivateKeyPem()));
        }

        log.Add($"Ordering a certificate for {string.Join(", ", record.Domains)} from {directoryUrl}...");
        AcmeOrder order = await client.CreateOrderAsync(record.Domains, cancellationToken);
        string challengeDirectory = Path.Combine(acmeWebroot, ".well-known", "acme-challenge");
        List<string> published = [];
        List<(IDnsProvider Provider, string Name, string Value, string Handle)> dnsRecords = [];
        IReadOnlyList<IDnsProvider>? providers = null;
        List<(AcmeChallenge Challenge, string AuthorizationUrl, string Domain)> pending = [];

        try
        {
            // Every answer is published first: a wildcard and its apex share one TXT name, both must be there.
            foreach (string authorizationUrl in order.Authorizations)
            {
                AcmeAuthorization authorization = await client.GetAuthorizationAsync(authorizationUrl, cancellationToken);

                // Still valid from a recent issuance: no new challenge.
                if (authorization.Status == "valid")
                {
                    log.Add($"{authorization.Domain} is already validated.");
                    continue;
                }

                if (authorization.Status != "pending")
                {
                    throw new AcmeException(
                        $"{authorization.Domain} cannot be validated ({authorization.FailureDetail ?? authorization.Status}).",
                        "validation"
                    );
                }

                string type = authorization.Wildcard ? "dns-01" : "http-01";

                AcmeChallenge challenge = authorization.Challenges
                                              .FirstOrDefault((AcmeChallenge candidate) => candidate.Type == type)
                                          ?? throw new AcmeException($"No {type} challenge offered for {authorization.Domain}.");

                if (!TokenPattern().IsMatch(challenge.Token))
                {
                    throw new AcmeException($"The ACME server sent an invalid challenge token for {authorization.Domain}.");
                }

                if (authorization.Wildcard)
                {
                    providers ??= await dnsProviders.CreateProvidersAsync(Http, cancellationToken);

                    string recordName = "_acme-challenge." + authorization.Domain;
                    string value = client.GetDnsTxtValue(challenge.Token);

                    dnsRecords.Add(await CreateTxtAsync(providers, recordName, value, log, cancellationToken));
                }
                else
                {
                    Directory.CreateDirectory(challengeDirectory);
                    string tokenPath = Path.Combine(challengeDirectory, challenge.Token);
                    await File.WriteAllTextAsync(tokenPath, client.GetKeyAuthorization(challenge.Token), cancellationToken);
                    published.Add(tokenPath);
                }

                pending.Add((challenge, authorizationUrl, (authorization.Wildcard ? "*." : string.Empty) + authorization.Domain));
            }

            foreach ((IDnsProvider _, string name, string value, string _) in dnsRecords)
            {
                log.Add($"Waiting for {name} to be visible in public DNS...");

                if (!await WaitForTxtAsync(name, value, cancellationToken))
                {
                    log.Add($"{name} is still not visible after {DnsPropagationTimeout.TotalMinutes:0} minutes: trying anyway.");
                }
            }

            foreach ((AcmeChallenge challenge, string authorizationUrl, string domain) in pending)
            {
                log.Add($"Validating {domain}...");
                await client.AcceptChallengeAsync(challenge.Url, cancellationToken);
                await WaitForAuthorizationAsync(client, authorizationUrl, cancellationToken);
            }

            log.Add("Issuing the certificate...");
            using ECDsa certificateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            order = await WaitForOrderAsync(client, order, "ready", cancellationToken);

            if (order.Status == "ready")
            {
                order = await client.FinalizeAsync(
                    order,
                    BuildCertificateSigningRequest(certificateKey, record.Domains),
                    cancellationToken
                );
            }

            order = await WaitForOrderAsync(client, order, "valid", cancellationToken);

            string chainPem = await client.DownloadCertificateAsync(
                order.Certificate ?? throw new AcmeException("The order is valid but has no certificate."),
                cancellationToken
            );

            string keyPem = certificateKey.ExportPkcs8PrivateKeyPem();

            // Checked before anything is replaced: a readable chain, the matching key, the expected names.
            using (X509Certificate2 issued = X509Certificate2.CreateFromPem(chainPem, keyPem))
            {
                X509SubjectAlternativeNameExtension? names = issued.Extensions
                    .OfType<X509SubjectAlternativeNameExtension>()
                    .FirstOrDefault();

                HashSet<string> covered = (names?.EnumerateDnsNames() ?? [])
                    .Select((string name) => name.ToLowerInvariant())
                    .ToHashSet();

                List<string> missing = record.Domains
                    .Where((string domain) => !covered.Contains(domain.ToLowerInvariant()))
                    .ToList();

                if (missing.Count > 0)
                {
                    throw new AcmeException("The certificate received does not cover " + string.Join(", ", missing) + ".");
                }
            }

            if (dryRun)
            {
                log.Add("Dry run: the certificate was issued by the staging server and not kept.");
                return string.Join(Environment.NewLine, log);
            }

            await SaveCertificateAsync(live, chainPem, keyPem, cancellationToken);
            Directory.CreateDirectory(RecordsDirectory);
            await File.WriteAllTextAsync(RecordPath(record.Name), JsonSerializer.Serialize(record, JsonOptions), cancellationToken);

            log.Add($"Saved in {live}.");
            return string.Join(Environment.NewLine, log);
        }
        finally
        {
            foreach (string path in published)
            {
                File.Delete(path);
            }

            foreach ((IDnsProvider provider, string name, string value, string handle) in dnsRecords)
            {
                try
                {
                    await provider.DeleteTxtAsync(name, value, handle, CancellationToken.None);
                }
                catch (Exception exception) when (exception is DnsProviderException or HttpRequestException)
                {
                    log.Add($"The TXT record {name} could not be removed ({exception.Message}): delete it by hand.");
                }
            }
        }
    }

    /// <summary>Creates the TXT record at the first configured provider that holds the zone.</summary>
    private static async Task<(IDnsProvider Provider, string Name, string Value, string Handle)> CreateTxtAsync(
        IReadOnlyList<IDnsProvider> providers,
        string recordName,
        string value,
        List<string> log,
        CancellationToken cancellationToken
    )
    {
        if (providers.Count == 0)
        {
            throw new AcmeException(
                $"{recordName} needs a DNS provider: add one in Certificates > DNS providers."
            );
        }

        foreach (IDnsProvider provider in providers)
        {
            try
            {
                log.Add($"Creating the TXT record {recordName} at {provider.Name}...");
                string handle = await provider.CreateTxtAsync(recordName, value, cancellationToken);

                return (provider, recordName, value, handle);
            }
            catch (DnsProviderException exception) when (exception.ZoneNotFound)
            {
                log.Add(exception.Message);
            }
        }

        throw new AcmeException($"None of the configured DNS providers holds the zone of {recordName}.");
    }

    /// <summary>Asks a public resolver (DNS over HTTPS) until the TXT value shows up. False after the timeout.</summary>
    private static async Task<bool> WaitForTxtAsync(string name, string value, CancellationToken cancellationToken)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow + DnsPropagationTimeout;

        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                using HttpRequestMessage request = new(
                    HttpMethod.Get,
                    $"https://cloudflare-dns.com/dns-query?name={Uri.EscapeDataString(name)}&type=TXT"
                );
                request.Headers.Accept.ParseAdd("application/dns-json");

                using HttpResponseMessage response = await Http.SendAsync(request, cancellationToken);
                string json = await response.Content.ReadAsStringAsync(cancellationToken);

                if (json.Contains(value, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            catch (HttpRequestException)
            {
                // The resolver is unreachable: keep waiting until the deadline.
            }

            await Task.Delay(DnsPropagationPoll, cancellationToken);
        }

        return false;
    }

    /// <summary>
    /// The PEM chain split as certbot lays it out: <c>cert.pem</c> (the leaf), <c>chain.pem</c> (the intermediates),
    /// <c>fullchain.pem</c> (both).
    /// </summary>
    public static (string Certificate, string Chain) SplitChain(string fullChainPem)
    {
        const string end = "-----END CERTIFICATE-----";
        int index = fullChainPem.IndexOf(end, StringComparison.Ordinal);

        if (index < 0)
        {
            return (fullChainPem, string.Empty);
        }

        int split = index + end.Length;

        return (fullChainPem[..split].Trim() + "\n", fullChainPem[split..].Trim() is { Length: > 0 } rest ? rest + "\n" : string.Empty);
    }

    private static async Task SaveCertificateAsync(
        string live,
        string chainPem,
        string keyPem,
        CancellationToken cancellationToken
    )
    {
        Directory.CreateDirectory(live);
        (string certificate, string chain) = SplitChain(chainPem);

        await WriteAtomicAsync(Path.Combine(live, "privkey.pem"), keyPem, secret: true, cancellationToken);
        await WriteAtomicAsync(Path.Combine(live, "cert.pem"), certificate, secret: false, cancellationToken);
        await WriteAtomicAsync(Path.Combine(live, "chain.pem"), chain, secret: false, cancellationToken);
        await WriteAtomicAsync(Path.Combine(live, "fullchain.pem"), chainPem, secret: false, cancellationToken);
    }

    private static async Task WriteAtomicAsync(string path, string content, bool secret, CancellationToken cancellationToken)
    {
        string temporary = path + ".tmp-roastgate";
        await File.WriteAllTextAsync(temporary, content, cancellationToken);

        if (secret && !OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        File.Move(temporary, path, overwrite: true);
    }

    private static async Task WaitForAuthorizationAsync(
        AcmeClient client,
        string authorizationUrl,
        CancellationToken cancellationToken
    )
    {
        while (true)
        {
            await Task.Delay(PollInterval, cancellationToken);
            AcmeAuthorization authorization = await client.GetAuthorizationAsync(authorizationUrl, cancellationToken);

            if (authorization.Status == "valid")
            {
                return;
            }

            if (authorization.Status != "pending")
            {
                throw new AcmeException(
                    $"Let's Encrypt refused {authorization.Domain}: {authorization.FailureDetail ?? authorization.Status}. Check that the name points to this server and that port 80 is reachable from the Internet.",
                    "validation"
                );
            }
        }
    }

    /// <summary>
    /// Waits for the order to reach <paramref name="expected"/> (ready: every authorization is valid; valid: the
    /// certificate is issued). An order already past ready is returned as it is.
    /// </summary>
    private static async Task<AcmeOrder> WaitForOrderAsync(
        AcmeClient client,
        AcmeOrder order,
        string expected,
        CancellationToken cancellationToken
    )
    {
        while (order.Status != expected && !(expected == "ready" && order.Status is "processing" or "valid"))
        {
            if (order.Status == "invalid")
            {
                throw new AcmeException("Let's Encrypt refused the order: " + (order.Error ?? "unknown reason") + ".");
            }

            await Task.Delay(PollInterval, cancellationToken);
            order = await client.GetOrderAsync(order.Url, cancellationToken);
        }

        return order;
    }

    private static byte[] BuildCertificateSigningRequest(ECDsa certificateKey, IReadOnlyList<string> domains)
    {
        X500DistinguishedNameBuilder subject = new();
        subject.AddCommonName(domains[0]);

        CertificateRequest request = new(subject.Build(), certificateKey, HashAlgorithmName.SHA256);
        SubjectAlternativeNameBuilder alternativeNames = new();

        foreach (string domain in domains)
        {
            alternativeNames.AddDnsName(domain);
        }

        request.CertificateExtensions.Add(alternativeNames.Build());

        return request.CreateSigningRequest();
    }

    private AcmeAccount? LoadAccount(bool staging)
    {
        string path = AccountPath(staging);

        return File.Exists(path)
            ? JsonSerializer.Deserialize<AcmeAccount>(File.ReadAllText(path), JsonOptions)
            : null;
    }

    private void SaveAccount(bool staging, AcmeAccount account)
    {
        Directory.CreateDirectory(Root);
        string path = AccountPath(staging);
        File.WriteAllText(path, JsonSerializer.Serialize(account, JsonOptions));

        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private string AccountPath(bool staging)
    {
        return Path.Combine(Root, staging ? "account-staging.json" : "account-production.json");
    }

    private string RecordPath(string name)
    {
        return Path.Combine(RecordsDirectory, name + ".json");
    }
}
