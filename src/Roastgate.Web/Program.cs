using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.AspNetCore.HttpOverrides;
using MudBlazor;
using MudBlazor.Services;
using Roastgate.Core;
using Roastgate.Core.Data;
using Roastgate.Core.Security;
using Roastgate.Core.Setup;
using Roastgate.Web;
using Roastgate.Web.Authentication;
using Roastgate.Web.Cli;
using Roastgate.Web.Middleware;
using Roastgate.Web.Services;

if (args.Length > 0)
{
    switch (args[0])
    {
        case "reset-password":
            return await ResetPasswordCommand.RunAsync();
        case "disable-2fa":
            return await DisableTwoFactorCommand.RunAsync();
    }
}

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
RoastgateOptions options = RoastgateOptions.FromEnvironment();

builder.Services.AddRoastgateCore(options);
builder.Services.AddSingleton<SignInTicketService>();
builder.Services.AddScoped<CurrentUser>();
builder.Services.AddSingleton(RenewalSchedule.Default);
builder.Services.AddSingleton(GeoIpUpdateSchedule.Default);
builder.Services.AddHostedService<CertificateRenewalService>();
builder.Services.AddHostedService<GeoIpUpdateService>();
builder.Services.AddHostedService<OAuth2ProxyService>();

// Session cookies and antiforgery tokens are encrypted with these keys. They live in the data volume so that
// recreating the container (an upgrade, for instance) does not sign everybody out.
builder.Services.AddDataProtection().SetApplicationName(AppInfo.AppName);
builder.Services.AddOptions<KeyManagementOptions>()
    .Configure<RoastgateOptions, ILoggerFactory>((keys, current, loggerFactory) =>
        keys.XmlRepository = new FileSystemXmlRepository(
            new DirectoryInfo(Path.Combine(current.DataDirectory, "keys")),
            loggerFactory
        )
    );

builder.Services.AddMudServices(mud =>
    {
        mud.SnackbarConfiguration.PositionClass = Defaults.Classes.Position.TopCenter;
        mud.SnackbarConfiguration.VisibleStateDuration = 5000;
        mud.SnackbarConfiguration.PreventDuplicates = false;
    }
);

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(cookie =>
    {
        cookie.Cookie.Name = "roastgate.auth";
        cookie.Cookie.HttpOnly = true;
        cookie.Cookie.SameSite = SameSiteMode.Strict;
        cookie.Cookie.SecurePolicy = options.SecureCookies
            ? CookieSecurePolicy.Always
            : CookieSecurePolicy.SameAsRequest;
        cookie.LoginPath = "/login";
        cookie.ReturnUrlParameter = "returnUrl";
        cookie.AccessDeniedPath = "/login";
        cookie.ExpireTimeSpan = TimeSpan.FromHours(12);
        cookie.SlidingExpiration = true;
        cookie.Events.OnValidatePrincipal = async context =>
        {
            // A cookie issued before the last password change carries an old security stamp: it is no longer valid.
            ISessionStamp sessionStamp = context.HttpContext.RequestServices.GetRequiredService<ISessionStamp>();

            if (
                !await AuthenticationHelper.IsCurrentAsync(
                    context.Principal,
                    sessionStamp,
                    context.HttpContext.RequestAborted
                )
            )
            {
                context.RejectPrincipal();

                await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            }
        };
    });

builder.Services.AddAuthorization();
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddScoped<AuthenticationStateProvider, StampRevalidatingAuthenticationStateProvider>();
builder.Services.AddRazorComponents().AddInteractiveServerComponents();

if (options.TrustForwardedHeaders)
{
    builder.Services.Configure<ForwardedHeadersOptions>(forwarded =>
    {
        forwarded.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
        forwarded.KnownIPNetworks.Clear();
        forwarded.KnownProxies.Clear();
    });
}

builder.Services.AddControllers();

WebApplication app = builder.Build();

bool databaseExisted = File.Exists(options.DatabasePath);

await app.Services.MigrateRoastgateDatabaseAsync();

app.Logger.LogInformation(
    databaseExisted
        ? "Using the existing database {DatabasePath}."
        : "No database found, created {DatabasePath}. If this container used to be set up, its data volume is missing.",
    options.DatabasePath
);

ISetupService setup = app.Services.GetRequiredService<ISetupService>();

await setup.InitializeAsync();

if (!setup.IsInitialized)
{
    app.Logger.LogWarning(
        "Roastgate is not set up yet. Open /setup in the browser and enter this setup token: {SetupToken}",
        setup.SetupToken
    );
}

if (options.TrustForwardedHeaders)
{
    app.UseForwardedHeaders();
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/error", createScopeForErrors: true);
}

app.UseStatusCodePagesWithReExecute("/error/not-found", createScopeForStatusCodePages: true);

// TLS is terminated by the host nginx (or a tunnel) in front of Roastgate, so there is no HTTPS redirection here.
app.UseMiddleware<LowercaseRouteMiddleware>();
app.UseMiddleware<SetupGuardMiddleware>();
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();
app.MapStaticAssets();
app.MapControllers();
app.MapRazorComponents<App>().AddInteractiveServerRenderMode();

await app.RunAsync();

return 0;

public partial class Program;
