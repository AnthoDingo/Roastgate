namespace Roastgate.Core.Settings;

public enum CertbotMode
{
    /// <summary>Use the certbot shipped inside the Roastgate image.</summary>
    Embedded,

    /// <summary>Use the certbot installed on the host (through HostExec).</summary>
    Host,

    Disabled,

    /// <summary>Use Roastgate's built-in ACME client (HTTP-01 through the ACME webroot): no certbot needed.</summary>
    Builtin,
}
