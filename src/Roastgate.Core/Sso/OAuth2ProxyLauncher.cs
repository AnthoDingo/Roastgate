using System.Diagnostics;

namespace Roastgate.Core.Sso;

public static class OAuth2ProxyLauncher
{
    // Docker's own DNS server (127.0.0.11) does not exist in the host's network: use the host's resolv.conf there.
    private const string HostDnsScript =
        """
        set -e
        file=$(mktemp)
        nsenter --target 1 --mount -- cat /etc/resolv.conf > "$file"
        chmod 644 "$file"
        mount --bind "$file" /etc/resolv.conf
        rm -f "$file"
        exec "$@"
        """;

    /// <summary>
    /// Runs the oauth2-proxy of the image, without root. When nginx is the host's, it joins the host's network (and
    /// only that), or nginx could not reach it on 127.0.0.1. The secrets travel in the environment: arguments are
    /// visible to every user of the machine.
    /// </summary>
    public static ProcessStartInfo BuildStartInfo(
        HostExecMode mode,
        IReadOnlyList<string> arguments,
        OAuth2ProxySecrets secrets
    )
    {
        List<string> command =
        [
            "setpriv", "--reuid=4180", "--regid=4180", "--clear-groups", "--no-new-privs", "--inh-caps=-all",
            "--bounding-set=-all", "--", "oauth2-proxy", .. arguments
        ];

        if (mode == HostExecMode.Nsenter)
        {
            command.InsertRange(0,
            [
                "nsenter", "--target", "1", "--net", "--", "unshare", "--mount", "--",
                "sh", "-c", HostDnsScript.ReplaceLineEndings("\n"), "sh"
            ]);
        }

        // The output is not redirected: it lands in the logs of the container.
        ProcessStartInfo startInfo = new(command[0], command.Skip(1)) { UseShellExecute = false };

        startInfo.Environment.Remove(RoastgateOptions.SetupTokenVariable);
        startInfo.Environment["OAUTH2_PROXY_CLIENT_SECRET"] = secrets.ClientSecret;
        startInfo.Environment["OAUTH2_PROXY_COOKIE_SECRET"] = secrets.CookieSecret;

        return startInfo;
    }
}
