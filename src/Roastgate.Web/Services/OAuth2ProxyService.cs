using System.ComponentModel;
using System.Diagnostics;
using Roastgate.Core;
using Roastgate.Core.Nginx;
using Roastgate.Core.Sso;

namespace Roastgate.Web.Services;

/// <summary>
/// Runs one oauth2-proxy for each enabled site that signs visitors in through it: started with Roastgate, restarted when
/// it exits or its site changes, stopped when the site is disabled or deleted.
/// </summary>
public sealed class OAuth2ProxyService(
    OAuth2ProxyManager manager,
    IConfigStore store,
    RoastgateOptions options,
    ILogger<OAuth2ProxyService> logger
) : BackgroundService
{
    private static readonly TimeSpan RestartInterval = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(5);

    private readonly SemaphoreSlim _changed = new(0);
    private readonly Dictionary<string, (OAuth2ProxyInstance Instance, Process Process)> _running = [];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        IReadOnlyList<OAuth2ProxyInstance> wanted = [];
        bool reread = true;

        store.Changed += OnChanged;

        try
        {
            while (true)
            {
                try
                {
                    if (reread)
                    {
                        wanted = await ReadAsync(stoppingToken);
                        reread = false;
                    }

                    Apply(wanted);
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    logger.LogError(exception, "Could not update the oauth2-proxy processes, trying again.");
                }

                // Without a change, this is only the pass that restarts what exited.
                reread |= await _changed.WaitAsync(RestartInterval, stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            // The application is shutting down.
        }
        finally
        {
            store.Changed -= OnChanged;

            foreach (string site in _running.Keys.ToList())
            {
                Stop(site);
            }
        }
    }

    private void OnChanged()
    {
        _changed.Release();
    }

    private async Task<IReadOnlyList<OAuth2ProxyInstance>> ReadAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<OAuth2ProxyInstance> instances = await manager.ListAsync(cancellationToken);

        foreach (OAuth2ProxyInstance instance in instances.Where(instance => instance.Secrets is null))
        {
            logger.LogWarning(
                "No usable secrets for {Site}: nobody can sign in until they are entered again in its SSO tab.",
                instance.Site
            );
        }

        return instances.Where(instance => instance.Secrets is not null).ToList();
    }

    private void Apply(IReadOnlyList<OAuth2ProxyInstance> wanted)
    {
        // Stop first: a new process may need the port of an old one.
        foreach ((string site, (OAuth2ProxyInstance current, Process process)) in _running.ToList())
        {
            if (process.HasExited)
            {
                logger.LogWarning("oauth2-proxy for {Site} exited with code {ExitCode}.", site, process.ExitCode);
                Stop(site);
            }
            else if (!wanted.Any(instance => instance.Matches(current)))
            {
                Stop(site);
            }
        }

        foreach (OAuth2ProxyInstance instance in wanted.Where(instance => !_running.ContainsKey(instance.Site)))
        {
            Start(instance);
        }
    }

    private void Start(OAuth2ProxyInstance instance)
    {
        try
        {
            Process process = Process.Start(
                OAuth2ProxyLauncher.BuildStartInfo(options.HostExecMode, instance.Arguments, instance.Secrets!)
            )!;

            _running[instance.Site] = (instance, process);

            logger.LogInformation("Started oauth2-proxy for {Site} ({Address}).", instance.Site, instance.Arguments[0]);
        }
        catch (Win32Exception exception)
        {
            logger.LogError(exception, "Could not start oauth2-proxy for {Site}.", instance.Site);
        }
    }

    private void Stop(string site)
    {
        if (!_running.Remove(site, out (OAuth2ProxyInstance Instance, Process Process) entry))
        {
            return;
        }

        using Process process = entry.Process;

        if (!process.HasExited)
        {
            // It keeps no state: the sessions live in the visitors' cookies.
            process.Kill(entireProcessTree: true);
            process.WaitForExit(StopTimeout);
            logger.LogInformation("Stopped oauth2-proxy for {Site}.", site);
        }
    }
}
