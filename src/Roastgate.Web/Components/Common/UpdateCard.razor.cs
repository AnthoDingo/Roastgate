using Microsoft.AspNetCore.Components;
using MudBlazor;
using Roastgate.Core.Updates;

namespace Roastgate.Web.Components.Common;

public partial class UpdateCard
{
    [Inject] private UpdateChecker Updates { get; set; } = null!;

    [Parameter] public string? Class { get; set; }

    private UpdateStatus? _status;

    private Severity StatusSeverity => _status switch
    {
        { UpdateAvailable: true } => Severity.Warning,
        { UpdateAvailable: false } => Severity.Success,
        _ => Severity.Info,
    };

    private string ChangesUrl =>
        $"{UpdateChecker.RepositoryUrl}/compare/v{_status?.Current.Split('-')[0]}...v{_status?.Latest}";

    // Not while prerendering: the page must not wait for GitHub.
    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        if (firstRender)
        {
            await CheckAsync(false);
            StateHasChanged();
        }
    }

    private async Task CheckAsync(bool refresh)
    {
        _status = null;
        _status = await Updates.CheckAsync(refresh);
    }
}
