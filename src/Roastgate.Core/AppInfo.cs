using System.Reflection;

namespace Roastgate.Core;

public static class AppInfo
{
    public const string AppName = "Roastgate";

    /// <summary>The version given to the build (see the Dockerfile), or "dev" for a local one.</summary>
    public static string Version { get; } = typeof(AppInfo).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
        ?.InformationalVersion.Split('+')[0] ?? "dev";
}
