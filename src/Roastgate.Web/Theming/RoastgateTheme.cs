using MudBlazor;

namespace Roastgate.Web.Theming;

/// <summary>Light and dark themes taken from the byteroast.fr (Docusaurus) palette.</summary>
public static class RoastgateTheme
{
    public const string Primary = "#ee8a26";
    public const string PrimaryDarkest = "#9f560d";
    public const string Ink = "#1c1e21";
    public const string InkSecondary = "#525860";
    public const string Border = "#dadde1";
    public const string Footer = "#303846";

    public static readonly MudTheme Theme = new()
    {
        PaletteLight = new PaletteLight
        {
            Primary = Primary,
            // White on #ee8a26 is only ~2.5:1, so primary buttons carry dark text instead.
            PrimaryContrastText = Ink,
            Secondary = Footer,
            SecondaryContrastText = "#ffffff",
            Tertiary = PrimaryDarkest,
            TertiaryContrastText = "#ffffff",
            Info = "#54c7ec",
            InfoContrastText = Ink,
            Success = "#00a400",
            SuccessContrastText = "#ffffff",
            Warning = "#ffba00",
            WarningContrastText = Ink,
            Error = "#fa383e",
            ErrorContrastText = "#ffffff",
            Background = "#ffffff",
            BackgroundGray = "#f5f6f7",
            Surface = "#ffffff",
            AppbarBackground = "#ffffff",
            AppbarText = Ink,
            DrawerBackground = "#ffffff",
            DrawerText = Ink,
            DrawerIcon = InkSecondary,
            TextPrimary = Ink,
            TextSecondary = InkSecondary,
            ActionDefault = InkSecondary,
            LinesDefault = Border,
            LinesInputs = Border,
            TableLines = Border,
            Divider = Border,
            DividerLight = "#ebedf0",
        },
        PaletteDark = new PaletteDark
        {
            Primary = Primary,
            PrimaryContrastText = Ink,
            Secondary = "#606770",
            SecondaryContrastText = "#ffffff",
            // Links: a light shade of the brand orange, readable on the dark background.
            Tertiary = "#f4b06c",
            TertiaryContrastText = Ink,
            Info = "#54c7ec",
            InfoContrastText = Ink,
            Success = "#3fbf3f",
            SuccessContrastText = Ink,
            Warning = "#ffba00",
            WarningContrastText = Ink,
            Error = "#ff6b6f",
            ErrorContrastText = Ink,
            Background = "#1b1b1d",
            BackgroundGray = "#242526",
            Surface = "#242526",
            AppbarBackground = "#242526",
            AppbarText = "#e3e3e3",
            DrawerBackground = "#1b1b1d",
            DrawerText = "#e3e3e3",
            DrawerIcon = "#b0b3b8",
            TextPrimary = "#e3e3e3",
            TextSecondary = "#b0b3b8",
            ActionDefault = "#b0b3b8",
            LinesDefault = "#444950",
            LinesInputs = "#606770",
            TableLines = "#444950",
            Divider = "#444950",
            DividerLight = "#303846",
        },
        LayoutProperties = new LayoutProperties
        {
            DefaultBorderRadius = "0.4rem",
        },
        Typography = new Typography
        {
            Default = new DefaultTypography
            {
                FontFamily =
                [
                    "system-ui", "-apple-system", "Segoe UI", "Roboto", "Ubuntu", "Cantarell", "Noto Sans", "sans-serif",
                ],
            },
        },
    };
}
