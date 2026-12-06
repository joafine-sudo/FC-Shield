using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Effects;

namespace FCShield.Services
{
    public enum AppTheme { Dark, Light, Neon, Ocean, Sunset, Forest, Crimson }

    /// <summary>
    /// Holds the colors of each theme and swaps them at runtime. Every brush in the UI is a
    /// DynamicResource, so the whole window re-colors instantly. No extra files are needed.
    /// The choice is remembered in %AppData%\FCShield\theme.txt.
    /// </summary>
    public static class ThemeManager
    {
        private static readonly string ThemeFile =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FCShield", "theme.txt");

        private static ResourceDictionary? _active;

        public static AppTheme Current { get; private set; } = AppTheme.Dark;

        public static event Action? ThemeChanged;

        /// <summary>Every theme with the name and description shown on the Themes page.</summary>
        public static readonly (AppTheme Theme, string Name, string Description)[] Catalog =
        {
            (AppTheme.Dark,    "Dark",    "Graphite surfaces with a calm blue accent. Easy on the eyes at night."),
            (AppTheme.Light,   "Light",   "Clean and bright. The original FC Shield look."),
            (AppTheme.Neon,    "Neon",    "Deep violet with glowing cyan and magenta highlights."),
            (AppTheme.Ocean,   "Ocean",   "Deep sea blues with an aqua accent and fresh mint highlights."),
            (AppTheme.Sunset,  "Sunset",  "Warm brown-black with a glowing orange and amber accent."),
            (AppTheme.Forest,  "Forest",  "Dark pine green with a bright green accent and lime highlights."),
            (AppTheme.Crimson, "Crimson", "Dark wine tones with a rose-red accent and violet highlights."),
        };

        /// <summary>The colors of a theme (used by the Themes page to draw the previews).</summary>
        public static IReadOnlyDictionary<string, string> Palette(AppTheme theme) => Colors(theme);

        // ============================= PALETTES =============================

        private static Dictionary<string, string> Colors(AppTheme theme) => theme switch
        {
            AppTheme.Light => new()
            {
                ["BgApp"] = "#EEF1F6", ["BgSidebar"] = "#FFFFFF", ["BgCard"] = "#FFFFFF", ["BgSubtle"] = "#F4F6FA",
                ["BgHover"] = "#EAEEF5", ["BgNavActive"] = "#E8F6EF",
                ["Accent"] = "#1AAE6F", ["AccentHover"] = "#13885A", ["AccentSoft"] = "#E8F6EF", ["Accent2"] = "#2F6FE4",
                ["TextPrimary"] = "#1F2430", ["TextSecondary"] = "#6B7280", ["TextOnAccent"] = "#FFFFFF", ["TextOnAccent2"] = "#FFFFFF",
                ["BorderSoft"] = "#E3E7EE", ["BorderStrong"] = "#CBD2DD",
                ["StatusOk"] = "#1AAE6F", ["OkSoft"] = "#E8F6EF", ["StatusDanger"] = "#E34850", ["DangerSoft"] = "#FDECEE",
                ["DangerBorder"] = "#F6D4D6", ["StatusWarn"] = "#E08A2C", ["WarnSoft"] = "#FDF3E3",
            },
            AppTheme.Neon => new()
            {
                ["BgApp"] = "#080511", ["BgSidebar"] = "#0C0819", ["BgCard"] = "#120C24", ["BgSubtle"] = "#1A1233",
                ["BgHover"] = "#251A47", ["BgNavActive"] = "#1B1240",
                ["Accent"] = "#00E5FF", ["AccentHover"] = "#6BF0FF", ["AccentSoft"] = "#0B2A38", ["Accent2"] = "#FF2BD6",
                ["TextPrimary"] = "#F4F0FF", ["TextSecondary"] = "#9A90C4", ["TextOnAccent"] = "#031318", ["TextOnAccent2"] = "#1A0014",
                ["BorderSoft"] = "#2B2050", ["BorderStrong"] = "#4A3A86",
                ["StatusOk"] = "#39FF88", ["OkSoft"] = "#0C2A1C", ["StatusDanger"] = "#FF3B6B", ["DangerSoft"] = "#34101E",
                ["DangerBorder"] = "#6B1D36", ["StatusWarn"] = "#FFB020", ["WarnSoft"] = "#33250A",
            },
            AppTheme.Ocean => new()
            {
                ["BgApp"] = "#07131A", ["BgSidebar"] = "#0A1B24", ["BgCard"] = "#0E2530", ["BgSubtle"] = "#13303D",
                ["BgHover"] = "#19404F", ["BgNavActive"] = "#0F3342",
                ["Accent"] = "#22C3E6", ["AccentHover"] = "#52D6F0", ["AccentSoft"] = "#0F3342", ["Accent2"] = "#4FE3B0",
                ["TextPrimary"] = "#E6F4F8", ["TextSecondary"] = "#84A9B6", ["TextOnAccent"] = "#031A21", ["TextOnAccent2"] = "#03231A",
                ["BorderSoft"] = "#17394A", ["BorderStrong"] = "#245268",
                ["StatusOk"] = "#3DDC97", ["OkSoft"] = "#0F2E25", ["StatusDanger"] = "#FF6B73", ["DangerSoft"] = "#2E1619",
                ["DangerBorder"] = "#5A2A2F", ["StatusWarn"] = "#F5A524", ["WarnSoft"] = "#2E2412",
            },
            AppTheme.Sunset => new()
            {
                ["BgApp"] = "#130C0B", ["BgSidebar"] = "#1A100E", ["BgCard"] = "#231612", ["BgSubtle"] = "#2D1C16",
                ["BgHover"] = "#3A251C", ["BgNavActive"] = "#3A2217",
                ["Accent"] = "#FF7A45", ["AccentHover"] = "#FF9568", ["AccentSoft"] = "#3A2217", ["Accent2"] = "#FFC24B",
                ["TextPrimary"] = "#FBEFE8", ["TextSecondary"] = "#B59A8C", ["TextOnAccent"] = "#1F0B03", ["TextOnAccent2"] = "#241800",
                ["BorderSoft"] = "#3A2820", ["BorderStrong"] = "#57392D",
                ["StatusOk"] = "#4ADE80", ["OkSoft"] = "#12281A", ["StatusDanger"] = "#FF5A6A", ["DangerSoft"] = "#351419",
                ["DangerBorder"] = "#66262E", ["StatusWarn"] = "#FFC24B", ["WarnSoft"] = "#33250A",
            },
            AppTheme.Forest => new()
            {
                ["BgApp"] = "#0A120D", ["BgSidebar"] = "#0E1812", ["BgCard"] = "#121F17", ["BgSubtle"] = "#182A1F",
                ["BgHover"] = "#20382A", ["BgNavActive"] = "#17321F",
                ["Accent"] = "#4ADE80", ["AccentHover"] = "#7BEBA0", ["AccentSoft"] = "#17321F", ["Accent2"] = "#C6E94A",
                ["TextPrimary"] = "#E8F3EA", ["TextSecondary"] = "#8AA896", ["TextOnAccent"] = "#05170B", ["TextOnAccent2"] = "#1A2105",
                ["BorderSoft"] = "#1F3527", ["BorderStrong"] = "#2E4D3A",
                ["StatusOk"] = "#4ADE80", ["OkSoft"] = "#123020", ["StatusDanger"] = "#FF6B73", ["DangerSoft"] = "#2E1619",
                ["DangerBorder"] = "#5A2A2F", ["StatusWarn"] = "#F5A524", ["WarnSoft"] = "#2E2412",
            },
            AppTheme.Crimson => new()
            {
                ["BgApp"] = "#120A0E", ["BgSidebar"] = "#190D13", ["BgCard"] = "#20111A", ["BgSubtle"] = "#2A1722",
                ["BgHover"] = "#38202D", ["BgNavActive"] = "#381827",
                ["Accent"] = "#F43F6E", ["AccentHover"] = "#FF6F93", ["AccentSoft"] = "#381827", ["Accent2"] = "#A78BFA",
                ["TextPrimary"] = "#FBEAF0", ["TextSecondary"] = "#B598A5", ["TextOnAccent"] = "#1F0510", ["TextOnAccent2"] = "#130B2A",
                ["BorderSoft"] = "#3A2030", ["BorderStrong"] = "#57314A",
                ["StatusOk"] = "#3DDC97", ["OkSoft"] = "#0F2E25", ["StatusDanger"] = "#FF7B54", ["DangerSoft"] = "#3A1A15",
                ["DangerBorder"] = "#6B2F24", ["StatusWarn"] = "#F5A524", ["WarnSoft"] = "#2E2412",
            },
            _ => new() // Dark
            {
                ["BgApp"] = "#0E1116", ["BgSidebar"] = "#12161D", ["BgCard"] = "#161B23", ["BgSubtle"] = "#1C222C",
                ["BgHover"] = "#232A36", ["BgNavActive"] = "#1B2740",
                ["Accent"] = "#5B8CFF", ["AccentHover"] = "#7BA2FF", ["AccentSoft"] = "#1B2740", ["Accent2"] = "#34D1BF",
                ["TextPrimary"] = "#E8ECF3", ["TextSecondary"] = "#8D97A8", ["TextOnAccent"] = "#0B1020", ["TextOnAccent2"] = "#06201C",
                ["BorderSoft"] = "#242B37", ["BorderStrong"] = "#323B4A",
                ["StatusOk"] = "#3DD68C", ["OkSoft"] = "#14291F", ["StatusDanger"] = "#FF6B73", ["DangerSoft"] = "#2E1619",
                ["DangerBorder"] = "#5A2A2F", ["StatusWarn"] = "#F5A524", ["WarnSoft"] = "#2E2412",
            }
        };

        private static Color C(string hex) => (Color)ColorConverter.ConvertFromString(hex);

        private static SolidColorBrush Brush(string hex)
        {
            var b = new SolidColorBrush(C(hex));
            b.Freeze();
            return b;
        }

        private static DropShadowEffect Shadow(string color, double opacity, double blur, double depth = 0)
        {
            var e = new DropShadowEffect { Color = C(color), Opacity = opacity, BlurRadius = blur, ShadowDepth = depth, Direction = 270 };
            e.Freeze();
            return e;
        }

        private static ResourceDictionary Build(AppTheme theme)
        {
            var dict = new ResourceDictionary();
            var colors = Colors(theme);

            foreach (var pair in colors)
                dict[pair.Key] = Brush(pair.Value);

            // Gradient behind the dashboard status card + glow effects (Neon glows the most).
            string heroFrom, heroTo;
            DropShadowEffect card, button, ringOk, ringDanger;

            switch (theme)
            {
                case AppTheme.Light:
                    heroFrom = "#EAF7F1"; heroTo = "#FFFFFF";
                    card = Shadow("#1F2430", 0.06, 14, 2);
                    button = Shadow("#000000", 0, 1);
                    ringOk = Shadow("#1AAE6F", 0, 1);
                    ringDanger = Shadow("#E34850", 0, 1);
                    break;
                case AppTheme.Neon:
                    heroFrom = "#221245"; heroTo = "#120C24";
                    card = Shadow("#00E5FF", 0.10, 20);
                    button = Shadow("#00E5FF", 0.55, 16);
                    ringOk = Shadow("#39FF88", 0.60, 24);
                    ringDanger = Shadow("#FF3B6B", 0.60, 24);
                    break;
                case AppTheme.Ocean:
                case AppTheme.Sunset:
                case AppTheme.Forest:
                case AppTheme.Crimson:
                    (heroFrom, heroTo) = theme switch
                    {
                        AppTheme.Ocean  => ("#0F3A4D", "#0E2530"),
                        AppTheme.Sunset => ("#3A1F14", "#231612"),
                        AppTheme.Forest => ("#17331F", "#121F17"),
                        _               => ("#3A1627", "#20111A"),
                    };
                    card = Shadow("#000000", 0, 1);
                    button = Shadow(colors["Accent"], 0.30, 14);
                    ringOk = Shadow(colors["StatusOk"], 0.30, 20);
                    ringDanger = Shadow(colors["StatusDanger"], 0.30, 20);
                    break;
                default:
                    heroFrom = "#1A2436"; heroTo = "#161B23";
                    card = Shadow("#000000", 0, 1);
                    button = Shadow("#000000", 0, 1);
                    ringOk = Shadow("#3DD68C", 0.25, 18);
                    ringDanger = Shadow("#FF6B73", 0.25, 18);
                    break;
            }

            var hero = new LinearGradientBrush(C(heroFrom), C(heroTo), new Point(0, 0), new Point(1, 1));
            hero.Freeze();

            dict["HeroBrush"] = hero;
            dict["CardEffect"] = card;
            dict["ButtonGlow"] = button;
            dict["RingGlowOk"] = ringOk;
            dict["RingGlowDanger"] = ringDanger;
            return dict;
        }

        // ============================= APPLY / SAVE =============================

        /// <summary>Loads the saved theme (Dark by default). Call before the main window is created.</summary>
        public static void ApplySaved()
        {
            var theme = AppTheme.Dark;
            try
            {
                if (File.Exists(ThemeFile) && Enum.TryParse(File.ReadAllText(ThemeFile).Trim(), true, out AppTheme saved))
                    theme = saved;
            }
            catch { /* unreadable file: fall back to Dark */ }

            Apply(theme, save: false);
        }

        public static void Apply(AppTheme theme, bool save = true)
        {
            var dict = Build(theme);

            var merged = Application.Current.Resources.MergedDictionaries;
            if (_active != null) merged.Remove(_active);
            merged.Add(dict);
            _active = dict;
            Current = theme;

            if (save)
            {
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(ThemeFile)!);
                    File.WriteAllText(ThemeFile, theme.ToString());
                }
                catch { /* not critical */ }
            }

            ThemeChanged?.Invoke();
        }

        // ---------- Title bar color (Windows 10 20H1+ / Windows 11) ----------

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        private const int DwmUseImmersiveDarkMode = 20;
        private const int DwmCaptionColor = 35;   // Windows 11 only

        /// <summary>Makes the native title bar follow the theme. Silently does nothing on unsupported systems.</summary>
        public static void ApplyTitleBar(Window window)
        {
            try
            {
                IntPtr hwnd = new WindowInteropHelper(window).EnsureHandle();

                int dark = Current == AppTheme.Light ? 0 : 1;
                DwmSetWindowAttribute(hwnd, DwmUseImmersiveDarkMode, ref dark, sizeof(int));

                if (Application.Current.Resources["BgApp"] is SolidColorBrush bg)
                {
                    int colorRef = bg.Color.R | (bg.Color.G << 8) | (bg.Color.B << 16); // 0x00BBGGRR
                    DwmSetWindowAttribute(hwnd, DwmCaptionColor, ref colorRef, sizeof(int));
                }
            }
            catch { /* cosmetic only */ }
        }
    }
}