using Microsoft.AspNetCore.Components;
using MudBlazor;
using Roastgate.Core.Certificates.Acme.Dns;
using Roastgate.Web.Services;

namespace Roastgate.Web.Pages.Certificates;

public partial class DnsProviderEdit
{
    [Inject] private DnsProviderStore Store { get; set; } = null!;
    [Inject] private CurrentUser User { get; set; } = null!;
    [Inject] private NavigationManager Navigation { get; set; } = null!;
    [Inject] private ISnackbar Snackbar { get; set; } = null!;

    [SupplyParameterFromQuery(Name = "id")]
    private Guid? Id { get; set; }

    // Only plain settings are loaded into the form: secrets never leave the server.
    private readonly Dictionary<string, string?> _values = [];
    private DnsProviderKind _kind = DnsProviderKind.Cloudflare;
    private DnsProviderKind? _storedKind;
    private string _name = string.Empty;
    private string? _error;
    private bool _isNew = true;
    private bool _loaded;
    private bool _notFound;
    private bool _isBusy;

    private bool HasStoredSecret => _storedKind == _kind;

    protected override async Task OnInitializedAsync()
    {
        if (Id is { } id)
        {
            DnsProviderEntry? entry = await Store.GetAsync(id);

            if (entry is null)
            {
                _notFound = true;
                return;
            }

            _isNew = false;
            _name = entry.Name;
            _kind = entry.Kind;
            _storedKind = entry.Kind;

            foreach (KeyValuePair<string, string> setting in entry.Settings)
            {
                _values[setting.Key] = setting.Value;
            }
        }

        _loaded = true;
    }

    private void KindChanged(DnsProviderKind kind)
    {
        _kind = kind;
        _values.Clear();
    }

    private async Task SaveAsync()
    {
        _isBusy = true;

        try
        {
            _error = await Store.SaveAsync(_isNew ? null : Id, _name, _kind, _values, await User.GetNameAsync());

            if (_error is null)
            {
                Snackbar.Add($"{_name.Trim()} was saved.", Severity.Success);
                Navigation.NavigateTo("/certificates");
            }
        }
        finally
        {
            _isBusy = false;
        }
    }
}
