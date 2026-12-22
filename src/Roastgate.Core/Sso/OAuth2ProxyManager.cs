using System.Globalization;
using System.Security.Cryptography;
using Roastgate.Core.Nginx;
using Roastgate.Core.Nginx.Generation;

namespace Roastgate.Core.Sso;

/// <summary>Knows which oauth2-proxy processes the enabled sites need, and picks the port of new ones.</summary>
public sealed class OAuth2ProxyManager(IConfigStore store, OAuth2ProxySecretStore secretStore)
{
    // Below the range Linux hands out to outgoing connections (32768 and up), so nothing takes the port by accident.
    private const int FirstPort = 20000;
    private const int LastPort = 29999;
    private const string ListenState = "0A";

    public async Task<IReadOnlyList<OAuth2ProxyInstance>> ListAsync(CancellationToken cancellationToken = default)
    {
        List<OAuth2ProxyInstance> instances = [];

        foreach ((ConfigEntry entry, SiteSpec spec) in await ManagedSitesAsync(cancellationToken))
        {
            if (!entry.Enabled || SiteSpecValidator.Validate(spec).Count > 0)
            {
                continue;
            }

            instances.Add(new OAuth2ProxyInstance(
                $"{entry.Area}/{entry.Name}",
                OAuth2ProxyArguments.For(spec),
                await secretStore.GetAsync(entry.Area, entry.Name, cancellationToken)
            ));
        }

        return instances;
    }

    /// <summary>
    /// A loopback address on a random free port. It is saved with the site, so nginx and oauth2-proxy still agree on it
    /// after a restart.
    /// </summary>
    public async Task<string> NewAddressAsync(CancellationToken cancellationToken = default)
    {
        HashSet<int> taken = ListeningPorts();

        foreach ((ConfigEntry _, SiteSpec spec) in await ManagedSitesAsync(cancellationToken))
        {
            if (Uri.TryCreate(spec.Sso?.Url, UriKind.Absolute, out Uri? address))
            {
                taken.Add(address.Port);
            }
        }

        int port;

        do
        {
            port = RandomNumberGenerator.GetInt32(FirstPort, LastPort + 1);
        } while (taken.Contains(port));

        return $"http://127.0.0.1:{port}";
    }

    private async Task<List<(ConfigEntry Entry, SiteSpec Spec)>> ManagedSitesAsync(CancellationToken cancellationToken)
    {
        List<(ConfigEntry Entry, SiteSpec Spec)> sites = [];

        foreach (ConfigArea area in new[] { ConfigArea.ReverseProxies, ConfigArea.Sites })
        {
            ConfigListing listing = await store.ListAsync(area, cancellationToken);

            foreach (ConfigEntry entry in listing.Entries.Where((ConfigEntry entry) => entry.Wizard))
            {
                ConfigFile? file = await store.ReadAsync(area, entry.Name, cancellationToken);

                if (file is not null &&
                    SiteMetadataFormat.Read(file.Content).Spec is { Sso: { Managed: true, UsesOAuth2Proxy: true } } spec)
                {
                    sites.Add((entry, spec));
                }
            }
        }

        return sites;
    }

    /// <summary>
    /// The TCP ports in use where nginx runs: process 1 is the host's with <c>pid: host</c>, the container's otherwise.
    /// </summary>
    private static HashSet<int> ListeningPorts()
    {
        HashSet<int> ports = [];

        foreach (string path in new[] { "/proc/1/net/tcp", "/proc/1/net/tcp6" })
        {
            try
            {
                ports.UnionWith(ParseListeningPorts(File.ReadLines(path)));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // Not on Linux, or IPv6 is off.
            }
        }

        return ports;
    }

    internal static IEnumerable<int> ParseListeningPorts(IEnumerable<string> lines)
    {
        foreach (string line in lines.Skip(1))
        {
            // "0: 0100007F:1F90 00000000:0000 0A ...": local address, remote address, state.
            string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);

            if (fields.Length > 3 && fields[3] == ListenState &&
                int.TryParse(fields[1].Split(':')[^1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int port))
            {
                yield return port;
            }
        }
    }
}
