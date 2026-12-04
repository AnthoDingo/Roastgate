using Microsoft.AspNetCore.Components;
using Microsoft.JSInterop;
using MudBlazor;
using Roastgate.Web.Theming;

namespace Roastgate.Web.Components.Layouts;

public partial class MainLayout
{
    private const string ThemeStorageKey = "roastgate.theme";

    [Inject] private IJSRuntime JS { get; set; } = null!;

    private MudThemeProvider _themeProvider = null!;
    private ThemeMode _themeMode = ThemeMode.System;
    private bool _systemDark;
    private bool _isDarkMode;
    private bool _drawerOpen = true;

    private string ThemeIcon => _themeMode switch
    {
        ThemeMode.Light => Icons.Material.Filled.LightMode,
        ThemeMode.Dark => Icons.Material.Filled.DarkMode,
        _ => Icons.Material.Filled.BrightnessAuto,
    };

    private string ThemeLabel => _themeMode switch
    {
        ThemeMode.Light => "Theme: light (click for dark)",
        ThemeMode.Dark => "Theme: dark (click for system)",
        _ => "Theme: system (click for light)",
    };

    protected override async Task OnAfterRenderAsync(bool firstRender)
    {
        if (!firstRender)
        {
            return;
        }

        string? stored = await JS.InvokeAsync<string?>("localStorage.getItem", ThemeStorageKey);

        if (Enum.TryParse(stored, out ThemeMode mode))
        {
            _themeMode = mode;
        }

        _systemDark = await _themeProvider.GetSystemDarkModeAsync();
        await _themeProvider.WatchSystemDarkModeAsync(OnSystemDarkModeChangedAsync);

        ApplyTheme();
        StateHasChanged();
    }

    private Task OnSystemDarkModeChangedAsync(bool dark)
    {
        _systemDark = dark;
        ApplyTheme();
        StateHasChanged();

        return Task.CompletedTask;
    }

    private async Task CycleThemeAsync()
    {
        _themeMode = _themeMode switch
        {
            ThemeMode.System => ThemeMode.Light,
            ThemeMode.Light => ThemeMode.Dark,
            _ => ThemeMode.System,
        };

        ApplyTheme();
        await JS.InvokeVoidAsync("localStorage.setItem", ThemeStorageKey, _themeMode.ToString());
    }

    private void ApplyTheme()
    {
        _isDarkMode = _themeMode switch
        {
            ThemeMode.Light => false,
            ThemeMode.Dark => true,
            _ => _systemDark,
        };
    }

    private void ToggleDrawer()
    {
        _drawerOpen = !_drawerOpen;
    }
}
