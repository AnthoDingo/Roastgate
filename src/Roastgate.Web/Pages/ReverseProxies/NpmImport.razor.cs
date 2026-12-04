using Microsoft.AspNetCore.Components;
using Microsoft.Data.Sqlite;
using MudBlazor;
using Roastgate.Core.Nginx;
using Roastgate.Core.Nginx.Npm;
using Roastgate.Web.Services;

namespace Roastgate.Web.Pages.ReverseProxies;

public partial class NpmImport
{
    [Inject] private NpmImportService Service { get; set; } = null!;
    [Inject] private IConfigStore Store { get; set; } = null!;
    [Inject] private CurrentUser User { get; set; } = null!;
    [Inject] private ISnackbar Snackbar { get; set; } = null!;

    private IReadOnlyList<NpmImportCandidate>? _candidates;
    private readonly HashSet<NpmImportCandidate> _selected = [];
    private readonly List<string> _failures = [];
    private ConfigResult? _result;
    private string? _error;
    private bool _loaded;
    private bool _isBusy;
    private int _progressDone;
    private int _progressTotal;
    private string? _progressLabel;

    protected override async Task OnInitializedAsync()
    {
        await LoadAsync();
    }

    private async Task LoadAsync()
    {
        _selected.Clear();

        try
        {
            _candidates = await Service.ListAsync();
            _error = null;
        }
        catch (SqliteException exception)
        {
            _error = exception.Message;
        }

        _loaded = true;
    }

    private void Toggle(NpmImportCandidate candidate, bool selected)
    {
        if (selected)
        {
            _selected.Add(candidate);
        }
        else
        {
            _selected.Remove(candidate);
        }
    }

    private async Task ImportAsync()
    {
        _isBusy = true;
        _failures.Clear();
        _result = null;

        try
        {
            string actor = await User.GetNameAsync();
            int imported = 0;
            List<NpmImportCandidate> batch = _selected.OrderBy(candidate => candidate.Host.Id).ToList();

            // The reload at the end counts as one more step.
            _progressDone = 0;
            _progressTotal = batch.Count + 1;

            foreach (NpmImportCandidate candidate in batch)
            {
                _progressLabel = $"Importing {candidate.FileName}...";
                StateHasChanged();

                ConfigResult result = await Service.ImportAsync(candidate, actor);
                _progressDone++;

                if (result.Succeeded)
                {
                    imported++;
                }
                else
                {
                    _failures.Add($"{candidate.FileName}: {result.Message} {result.NginxOutput}".Trim());
                }
            }

            if (imported > 0)
            {
                _progressLabel = "Reloading nginx...";
                StateHasChanged();

                Snackbar.Add($"{imported} reverse prox{(imported == 1 ? "y" : "ies")} imported.", Severity.Success);
                _result = Snackbar.ToastSuccess(await Store.ReloadNginxAsync(actor));
            }

            await LoadAsync();
        }
        finally
        {
            _isBusy = false;
            _progressTotal = 0;
        }
    }
}
