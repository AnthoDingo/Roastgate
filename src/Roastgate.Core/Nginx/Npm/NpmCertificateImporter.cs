using System.Text;
using System.Text.RegularExpressions;

namespace Roastgate.Core.Nginx.Npm;

/// <summary>
/// Copies an Nginx Proxy Manager certificate into Roastgate's Let's Encrypt directory as a certbot lineage
/// (<c>archive/</c>, <c>live/</c> links, <c>renewal/</c>), so it is listed and renewed like the others.
/// Uploaded certificates get <c>live/</c> files only: certbot cannot renew them.
/// </summary>
public static partial class NpmCertificateImporter
{
    private static readonly string[] Parts = ["cert", "chain", "fullchain", "privkey"];

    private static readonly string[] KeptRenewalParams = ["account", "server", "key_type", "elliptic_curve", "rsa_key_size"];

    [GeneratedRegex(@"^(?<part>cert|chain|fullchain|privkey)(?<index>\d+)\.pem\z")]
    private static partial Regex ArchiveFile();

    [GeneratedRegex(@"^\s*(?<key>[a-z_]+)\s*=\s*(?<value>.*?)\s*$")]
    private static partial Regex ConfLine();

    /// <summary>Imports the certificate of <paramref name="host"/> as <paramref name="name"/>. Returns an error, or null.</summary>
    public static async Task<string?> ImportAsync(
        NpmProxyHost host,
        string name,
        string npmDirectory,
        string npmLetsEncryptDirectory,
        string letsEncryptDirectory,
        string acmeWebroot,
        CancellationToken cancellationToken = default
    )
    {
        string live = Path.Combine(letsEncryptDirectory, "live", name);

        if (File.Exists(Path.Combine(live, "fullchain.pem")))
        {
            // Already imported (several proxy hosts share it), or issued again by Roastgate.
            return null;
        }

        string lineage = "npm-" + host.CertificateId;

        if (host.CertificateProvider != "letsencrypt")
        {
            string custom = Path.Combine(npmDirectory, "custom_ssl", lineage);

            if (!File.Exists(Path.Combine(custom, "fullchain.pem")) || !File.Exists(Path.Combine(custom, "privkey.pem")))
            {
                return $"The uploaded certificate is missing from {custom}.";
            }

            Directory.CreateDirectory(live);
            File.Copy(Path.Combine(custom, "fullchain.pem"), Path.Combine(live, "fullchain.pem"));
            File.Copy(Path.Combine(custom, "privkey.pem"), Path.Combine(live, "privkey.pem"));

            return null;
        }

        string sourceArchive = Path.Combine(npmLetsEncryptDirectory, "archive", lineage);

        if (!Directory.Exists(sourceArchive))
        {
            return $"The certificate is missing from {sourceArchive}. Mount NPM's letsencrypt directory.";
        }

        int latest = Directory.EnumerateFiles(sourceArchive)
            .Select(file => ArchiveFile().Match(Path.GetFileName(file)))
            .Where(match => match.Success)
            .Select(match => int.Parse(match.Groups["index"].Value))
            .DefaultIfEmpty(0)
            .Max();

        if (latest == 0)
        {
            return $"{sourceArchive} holds no certificate.";
        }

        string archive = Path.Combine(letsEncryptDirectory, "archive", name);
        Directory.CreateDirectory(archive);

        foreach (string file in Directory.EnumerateFiles(sourceArchive))
        {
            if (ArchiveFile().IsMatch(Path.GetFileName(file)))
            {
                File.Copy(file, Path.Combine(archive, Path.GetFileName(file)), overwrite: true);
            }
        }

        Directory.CreateDirectory(live);

        foreach (string part in Parts)
        {
            File.CreateSymbolicLink(Path.Combine(live, part + ".pem"), $"../../archive/{name}/{part}{latest}.pem");
        }

        // certbot needs the ACME account the certificate was issued with to renew it.
        CopyMissing(Path.Combine(npmLetsEncryptDirectory, "accounts"), Path.Combine(letsEncryptDirectory, "accounts"));

        string sourceRenewal = Path.Combine(npmLetsEncryptDirectory, "renewal", lineage + ".conf");
        string? source = File.Exists(sourceRenewal) ? await File.ReadAllTextAsync(sourceRenewal, cancellationToken) : null;

        Directory.CreateDirectory(Path.Combine(letsEncryptDirectory, "renewal"));
        await File.WriteAllTextAsync(
            Path.Combine(letsEncryptDirectory, "renewal", name + ".conf"),
            RenewalConf(name, letsEncryptDirectory, acmeWebroot, host.CertificateDomains, source),
            cancellationToken
        );

        return null;
    }

    /// <summary>
    /// A renewal file for the copied lineage, renewed through the HTTP challenge on Roastgate's webroot. The account,
    /// server and key settings come from NPM's file.
    /// </summary>
    public static string RenewalConf(
        string name,
        string letsEncryptDirectory,
        string acmeWebroot,
        IReadOnlyList<string> domains,
        string? source
    )
    {
        string root = letsEncryptDirectory.TrimEnd('/');
        StringBuilder text = new();

        text.Append("# Imported from Nginx Proxy Manager by Roastgate.\n");
        text.Append($"archive_dir = {root}/archive/{name}\n");

        foreach (string part in Parts)
        {
            text.Append($"{part} = {root}/live/{name}/{part}.pem\n");
        }

        text.Append("\n[renewalparams]\n");

        bool inParams = false;

        foreach (string line in (source ?? string.Empty).Split('\n'))
        {
            string trimmed = line.Trim();

            if (trimmed.StartsWith('['))
            {
                inParams = trimmed == "[renewalparams]";
                continue;
            }

            Match match = ConfLine().Match(line);

            if (inParams && match.Success && KeptRenewalParams.Contains(match.Groups["key"].Value))
            {
                text.Append($"{match.Groups["key"].Value} = {match.Groups["value"].Value}\n");
            }
        }

        text.Append("authenticator = webroot\n");
        text.Append($"webroot_path = {acmeWebroot},\n");
        text.Append("[[webroot_map]]\n");

        foreach (string domain in domains)
        {
            text.Append($"{domain} = {acmeWebroot}\n");
        }

        return text.ToString();
    }

    private static void CopyMissing(string source, string destination)
    {
        if (!Directory.Exists(source))
        {
            return;
        }

        foreach (string file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            string target = Path.Combine(destination, Path.GetRelativePath(source, file));

            if (!File.Exists(target))
            {
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                File.Copy(file, target);
            }
        }
    }
}
