using System;
using System.Collections.ObjectModel;
using System.Windows.Threading;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using FCShield.Models;
using FCShield.Services;

namespace FCShield
{
    /// <summary>One line in the dashboard's "Recent activity" list.</summary>
    /// <param name="Kind">"Clean", "Threat" or "Warning" (drives the color).</param>
    public sealed record ActivityItem(string Title, string Detail, string Verdict, string Kind);

    public partial class MainWindow : Window
    {
        private readonly VirusTotalService _virusTotal = new();
        private readonly MalwareBazaarService _malwareBazaar = new();
        private readonly UrlhausService _urlhaus = new();
        private readonly HostsFileService _hostsFile = new();
        private readonly WhoisService _whois = new();

        private readonly YarifyService _yaraify = new();
        private readonly ThreatFoxService _threatFox = new();

        // API keys are built into the app (see Services/ApiKeyStore.cs); users never see or edit them.
        private ApiKeyStore _keys = ApiKeyStore.Load();

        // Watches folders (Downloads by default) and auto-checks new files as they appear.
        private readonly RealtimeProtectionService _realtime;

        // Checks GitHub for a newer FCShield.exe and can install it in place.
        private readonly UpdateService _updater = new();

        private readonly ObservableCollection<string> _blockedSites = new();
        private readonly ObservableCollection<ActivityItem> _activity = new();

        // Dashboard stats
        private int _threatsDetected = 0;
        private DateTime? _lastScanTime = null;

        // Becomes true at the end of the constructor, so the Checked events that fire
        // while the XAML is being loaded are ignored.
        private bool _ready = false;

        private const string DiscordUrl = "https://discord.gg/We6xFMA8uY";
        private const string WebsiteUrl = "https://fc-cloud.vercel.app/";
        private const string DonateUrl  = "https://www.paypal.com/donate/?hosted_button_id=PRUM8MUJVJ284";

        public MainWindow()
        {
            InitializeComponent();

            LstBlockedSites.ItemsSource = _blockedSites;
            LstActivity.ItemsSource = _activity;

            LoadSecurityTips();
            LoadBlockedSites();
            RefreshKeyStatus();
            BuildThemeCards();
            SelectThemeCard(ThemeManager.Current);

            // Keep the native title bar in sync with the theme.
            SourceInitialized += (_, _) => ThemeManager.ApplyTitleBar(this);
            ThemeManager.ThemeChanged += () => ThemeManager.ApplyTitleBar(this);

            _realtime = new RealtimeProtectionService(_virusTotal, _malwareBazaar, _yaraify, _threatFox, _keys);
            _realtime.FileChecked += Realtime_FileChecked;
            ToastNotifier.Responded += ToastNotifier_Responded;
            Closed += (_, _) =>
            {
                _realtime.Dispose();
                ToastNotifier.Responded -= ToastNotifier_Responded;
            };
            // Real-time protection cannot be turned off: it always starts with the app, and if it
            // ever stops (e.g. the watched folder was unavailable) it is restarted automatically.
            _realtime.Start();
            UpdateRealtimeUi();
            var guard = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
            guard.Tick += (_, _) =>
            {
                if (!_realtime.IsRunning) _realtime.Start();
                UpdateRealtimeUi();
            };
            guard.Start();

            _ready = true;
            ShowPanel("Home");
            _ = BackgroundCleanupScanAsync();

            _ = CheckForUpdatesAsync();
        }

        // ============================= NAVIGATION =============================

        private RadioButton NavFor(string tag) => tag switch
        {
            "Home"    => NavHome,
            "Scanner" => NavScanner,
            "Url"     => NavUrl,
            "Whois"   => NavWhois,
            "Blocker" => NavBlocker,
            "Tips"    => NavTips,
            "Themes"  => NavThemes,
            "Cleanup" => NavCleanup,
            _         => NavAbout
        };

        private void Nav_Checked(object sender, RoutedEventArgs e)
        {
            if (!_ready) return;
            ShowPanel((string)((RadioButton)sender).Tag);
        }

        /// <summary>Selects a sidebar item (which shows its panel).</summary>
        private void NavigateTo(string tag)
        {
            var nav = NavFor(tag);
            if (nav.IsChecked == true) ShowPanel(tag);
            else nav.IsChecked = true;   // raises Checked -> ShowPanel
        }

        private void ShowPanel(string tag)
        {
            UIElement[] panels = { PanelHome, PanelScanner, PanelUrl, PanelWhois, PanelBlocker, PanelTips, PanelThemes, PanelCleanup, PanelAbout };
            foreach (var p in panels) p.Visibility = Visibility.Collapsed;

            switch (tag)
            {
                case "Home":    PanelHome.Visibility    = Visibility.Visible; UpdateHomeDashboard(); RefreshHomeRows(); break;
                case "Scanner": PanelScanner.Visibility = Visibility.Visible; break;
                case "Url":     PanelUrl.Visibility     = Visibility.Visible; break;
                case "Whois":   PanelWhois.Visibility   = Visibility.Visible; break;
                case "Blocker": PanelBlocker.Visibility = Visibility.Visible; LoadBlockedSites(); break;
                case "Tips":    PanelTips.Visibility    = Visibility.Visible; break;
                case "Themes":  PanelThemes.Visibility  = Visibility.Visible; break;
                case "Cleanup": PanelCleanup.Visibility = Visibility.Visible; _ = ScanCleanupAsync(); break;
                default:        PanelAbout.Visibility   = Visibility.Visible; break;
            }
        }

        private void HomeGoScanner_Click(object sender, RoutedEventArgs e) => NavigateTo("Scanner");
        private void HomeGoUrl_Click(object sender, RoutedEventArgs e) => NavigateTo("Url");
        private void HomeGoCleanup_Click(object sender, RoutedEventArgs e) => NavigateTo("Cleanup");

        // ============================= THEMES =============================

        private readonly Dictionary<AppTheme, RadioButton> _themeCards = new();

        private static Brush Hex(string hex) => (Brush)new BrushConverter().ConvertFromString(hex)!;

        /// <summary>Creates one preview card per theme in ThemeManager.Catalog, drawn with that theme's own colors.</summary>
        private void BuildThemeCards()
        {
            foreach (var (theme, name, description) in ThemeManager.Catalog)
            {
                var card = new RadioButton
                {
                    GroupName = "Theme",
                    Style = (Style)FindResource("ThemeCard"),
                    Tag = theme,
                    Width = 205,
                    Margin = new Thickness(0, 0, 14, 14),
                    Content = BuildThemePreview(ThemeManager.Palette(theme), name, description)
                };
                card.Checked += Theme_Checked;
                ThemeCards.Children.Add(card);
                _themeCards[theme] = card;
            }
        }

        private static UIElement BuildThemePreview(IReadOnlyDictionary<string, string> p, string name, string description)
        {
            static Border Pill(string color, double height, double bottom) => new()
            {
                Height = height,
                CornerRadius = new CornerRadius(height / 2),
                Background = Hex(color),
                Margin = new Thickness(0, 0, 0, bottom)
            };

            var mini = new Border
            {
                Height = 124,
                CornerRadius = new CornerRadius(10),
                Background = Hex(p["BgApp"]),
                BorderBrush = Hex(p["BorderSoft"]),
                BorderThickness = new Thickness(1),
                ClipToBounds = true
            };

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(42) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var sideStack = new StackPanel { Margin = new Thickness(10, 14, 10, 0) };
            sideStack.Children.Add(Pill(p["Accent"], 6, 9));
            sideStack.Children.Add(Pill(p["BorderStrong"], 6, 9));
            sideStack.Children.Add(Pill(p["BorderStrong"], 6, 0));
            grid.Children.Add(new Border { Background = Hex(p["BgSidebar"]), Child = sideStack });

            var main = new StackPanel { Margin = new Thickness(14, 14, 14, 0) };
            Grid.SetColumn(main, 1);
            main.Children.Add(new Border
            {
                Height = 8,
                Width = 74,
                HorizontalAlignment = HorizontalAlignment.Left,
                CornerRadius = new CornerRadius(4),
                Background = Hex(p["TextPrimary"]),
                Margin = new Thickness(0, 0, 0, 12)
            });

            var chips = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
            chips.Children.Add(new Border { Width = 50, Height = 16, CornerRadius = new CornerRadius(8), Background = Hex(p["Accent"]) });
            chips.Children.Add(new Border { Width = 22, Height = 16, CornerRadius = new CornerRadius(8), Background = Hex(p["Accent2"]), Margin = new Thickness(8, 0, 0, 0) });
            main.Children.Add(new Border
            {
                Height = 48,
                CornerRadius = new CornerRadius(9),
                Background = Hex(p["BgCard"]),
                BorderBrush = Hex(p["BorderSoft"]),
                BorderThickness = new Thickness(1),
                Child = chips
            });
            grid.Children.Add(main);
            mini.Child = grid;

            var title = new TextBlock { Text = name, Style = (Style)Application.Current.FindResource("CardTitle"), Margin = new Thickness(2, 14, 0, 0) };
            var desc = new TextBlock { Text = description, FontSize = 12.5, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(2, 4, 2, 0) };
            desc.SetResourceReference(TextBlock.ForegroundProperty, "TextSecondary");

            var stack = new StackPanel();
            stack.Children.Add(mini);
            stack.Children.Add(title);
            stack.Children.Add(desc);
            return stack;
        }

        private void SelectThemeCard(AppTheme theme)
        {
            if (_themeCards.TryGetValue(theme, out var card)) card.IsChecked = true;
        }

        private void Theme_Checked(object sender, RoutedEventArgs e)
        {
            if (!_ready) return;
            ThemeManager.Apply((AppTheme)((RadioButton)sender).Tag);
        }

        // ============================= CLEAN UP =============================

        private CleanupScan? _cleanup;
        private bool _cleanScanning;
        private readonly Dictionary<string, bool> _cleanSelected = new();

        private bool IsCleanSelected(CleanupCategory c) => _cleanSelected.TryGetValue(c.Id, out var v) ? v : c.Recommended;
        private List<string> SelectedCleanIds() => CleanupService.Categories.Where(IsCleanSelected).Select(c => c.Id).ToList();

        private async Task ScanCleanupAsync()
        {
            if (_cleanScanning) return;
            _cleanScanning = true;
            BtnCleanScan.IsEnabled = false;
            BtnCleanNow.IsEnabled = false;
            CleanBar.Visibility = Visibility.Visible;
            try
            {
                _cleanup = await Task.Run(CleanupService.Scan);
                RenderCleanupRows(_cleanup);
                RefreshHomeRows();
            }
            catch (Exception ex)
            {
                CleanResultPanel.Children.Clear();
                AddBanner(CleanResultPanel, $"Could not scan: {ex.Message}", "Warning");
            }
            finally
            {
                _cleanScanning = false;
                BtnCleanScan.IsEnabled = true;
                CleanBar.Visibility = Visibility.Collapsed;
                UpdateCleanupSummary();
            }
        }

        /// <summary>Builds one row per cleanup category (checkbox, name, description, size).</summary>
        private void RenderCleanupRows(CleanupScan scan)
        {
            CleanCategories.Children.Clear();
            foreach (var item in scan.Items)
            {
                var cat = item.Category;

                var row = new Border { CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 12, 14, 12), Margin = new Thickness(0, 0, 0, 8) };
                row.SetResourceReference(Border.BackgroundProperty, "BgSubtle");

                var grid = new Grid();
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var text = new StackPanel();
                text.Children.Add(MakeText(cat.Name, "TextPrimary", 13.5, FontWeights.SemiBold));
                var desc = MakeText(cat.Description, "TextSecondary", 12);
                desc.Margin = new Thickness(0, 2, 0, 0);
                text.Children.Add(desc);
                if (cat.Warning != null)
                {
                    var warn = MakeText(cat.Warning, "StatusWarn", 12);
                    warn.Margin = new Thickness(0, 4, 0, 0);
                    text.Children.Add(warn);
                }

                var box = new CheckBox
                {
                    Style = (Style)FindResource("CleanCheck"),
                    IsChecked = IsCleanSelected(cat),
                    Content = text
                };
                box.Click += (_, _) =>
                {
                    _cleanSelected[cat.Id] = box.IsChecked == true;
                    UpdateCleanupSummary();
                };
                grid.Children.Add(box);

                var size = MakeText(item.Bytes > 0 ? CleanupService.Format(item.Bytes) : "Nothing found",
                    item.Bytes > 0 ? "TextPrimary" : "TextSecondary", 13, item.Bytes > 0 ? FontWeights.Bold : null);
                size.Margin = new Thickness(16, 0, 0, 0);
                size.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(size, 1);
                grid.Children.Add(size);

                row.Child = grid;
                CleanCategories.Children.Add(row);
            }
            UpdateCleanupSummary();
        }

        /// <summary>Updates the disk bar and the numbers for whatever is ticked right now.</summary>
        private void UpdateCleanupSummary()
        {
            if (_cleanup is not { } scan) return;

            long selected = scan.BytesOf(SelectedCleanIds());
            var d = scan.Disk;
            long used = Math.Max(0, d.Total - d.Free);
            long junk = Math.Min(selected, used);

            ColDiskUsed.Width = new GridLength(used - junk, GridUnitType.Star);
            ColDiskJunk.Width = new GridLength(junk, GridUnitType.Star);
            ColDiskFree.Width = new GridLength(Math.Max(1, d.Free), GridUnitType.Star);

            TxtDiskTitle.Text = $"Disk space ({d.Name})";
            TxtDiskFree.Text = CleanupService.Format(d.Free);
            TxtDiskAfter.Text = CleanupService.Format(d.Free + selected);
            TxtDiskGain.Text = selected > 0 ? "+" + CleanupService.Format(selected) : "Nothing selected";
            TxtDiskTotal.Text = CleanupService.Format(d.Total);

            BtnCleanNow.IsEnabled = selected > 0 && !_cleanScanning;
        }

        private async void BtnCleanScan_Click(object sender, RoutedEventArgs e)
        {
            CleanResultPanel.Children.Clear();
            await ScanCleanupAsync();
        }

        private async void BtnCleanNow_Click(object sender, RoutedEventArgs e)
        {
            if (_cleanup is null) return;
            var ids = SelectedCleanIds();
            var chosen = _cleanup.Items.Where(i => ids.Contains(i.Category.Id) && i.Bytes > 0).ToList();
            if (chosen.Count == 0) return;

            string list = string.Join("\n", chosen.Select(i => $"•  {i.Category.Name} ({CleanupService.Format(i.Bytes)})"));
            string warnings = string.Concat(chosen.Where(i => i.Category.Warning != null).Select(i => $"\n\n{i.Category.Name}: {i.Category.Warning}"));

            var ask = MessageBox.Show(
                $"FC Shield will permanently delete:\n\n{list}{warnings}\n\nThis can't be undone. Continue?",
                "Clean up", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (ask != MessageBoxResult.Yes) return;

            BtnCleanNow.IsEnabled = false;
            BtnCleanScan.IsEnabled = false;
            CleanBar.Visibility = Visibility.Visible;
            CleanResultPanel.Children.Clear();

            try
            {
                var result = await Task.Run(() => CleanupService.Clean(ids));
                string text = $"Done! {CleanupService.Format(result.Freed)} freed.";
                if (result.Skipped > 0) text += $" {result.Skipped:N0} file(s) in use were skipped.";
                AddBanner(CleanResultPanel, text, "Clean");
                foreach (var note in result.Notes) AddStatusLine(CleanResultPanel, note, "TextSecondary");

                _activity.Insert(0, new ActivityItem("Clean up", $"Freed {CleanupService.Format(result.Freed)} · {DateTime.Now:HH:mm}", "Cleaned", "Clean"));
                while (_activity.Count > 6) _activity.RemoveAt(_activity.Count - 1);
                UpdateHomeDashboard();
            }
            catch (Exception ex)
            {
                AddBanner(CleanResultPanel, $"Clean up failed: {ex.Message}", "Warning");
            }

            await ScanCleanupAsync();
        }

        // ============================= HOME: CHECK NOW =============================

        private async Task BackgroundCleanupScanAsync()
        {
            try
            {
                _cleanup = await Task.Run(CleanupService.Scan);
                RefreshHomeRows();
            }
            catch { }
        }

        /// <summary>Quick security check: re-measures the junk files and refreshes the status list.</summary>
        private async void BtnCheckNow_Click(object sender, RoutedEventArgs e)
        {
            BtnCheckNow.IsEnabled = false;
            TxtCheckNow.Text = "Checking...";
            try
            {
                _cleanup = await Task.Run(CleanupService.Scan);
                _lastScanTime = DateTime.Now;
                _activity.Insert(0, new ActivityItem("Security check", $"Quick check · {_lastScanTime:HH:mm}", "Done", "Clean"));
                while (_activity.Count > 6) _activity.RemoveAt(_activity.Count - 1);
            }
            catch { }
            finally
            {
                BtnCheckNow.IsEnabled = true;
                TxtCheckNow.Text = "Check now";
            }
            UpdateHomeDashboard();
            RefreshHomeRows();
        }

        private void RefreshHomeRows()
        {
            bool rt = _realtime.IsRunning;
            SetSourceStatus(DotRowRealtime, TxtRowRealtime, rt, "Real-time protection is on", "Starting...");

            if (_cleanup is { } c)
            {
                long junk = c.RecommendedBytes;
                SetSourceStatus(DotRowCleanup, TxtRowCleanup, junk < (1L << 30),
                    junk == 0 ? "Nothing to clean" : $"{CleanupService.Format(junk)} can be cleaned",
                    $"{CleanupService.Format(junk)} can be cleaned");
            }
            else
                SetSourceStatus(DotRowCleanup, TxtRowCleanup, false, "", "Checking...");

            SetSourceStatus(DotRowWeb, TxtRowWeb, true,
                _blockedSites.Count == 0 ? "No websites blocked" : $"{_blockedSites.Count} website(s) blocked");

            bool keys = !string.IsNullOrEmpty(_keys.VirusTotal) && !string.IsNullOrEmpty(_keys.AbuseCh);
            SetSourceStatus(DotRowEngines, TxtRowEngines, keys, "70+ antivirus engines ready", "API key missing");
        }

        // ============================= EXTERNAL LINKS =============================

        private void BtnDiscord_Click(object sender, RoutedEventArgs e) => OpenUrl(DiscordUrl);
        private void BtnWebsite_Click(object sender, RoutedEventArgs e) => OpenUrl(WebsiteUrl);
        private void BtnDonate_Click(object sender, RoutedEventArgs e) => OpenUrl(DonateUrl);

        private void OpenUrl(string url)
        {
            try
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not open link:\n{ex.Message}", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        // ============================= API KEYS =============================

        private void RefreshKeyStatus()
        {
            SetSourceStatus(DotVt, TxtVtStatus, !string.IsNullOrEmpty(_keys.VirusTotal));
            SetSourceStatus(DotMb, TxtMbStatus, !string.IsNullOrEmpty(_keys.MalwareBazaar));
            SetSourceStatus(DotUh, TxtUhStatus, !string.IsNullOrEmpty(_keys.Urlhaus));

            SetSourceStatus(DotYfy, TxtYfyStatus, !string.IsNullOrEmpty(_keys.AbuseCh));
            SetSourceStatus(DotTf, TxtTfStatus, !string.IsNullOrEmpty(_keys.AbuseCh));
        }

        private static void SetSourceStatus(System.Windows.Shapes.Ellipse dot, TextBlock label, bool ready,
            string readyText = "Ready", string missingText = "Key missing")
        {
            dot.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, ready ? "StatusOk" : "StatusWarn");
            label.Text = ready ? readyText : missingText;
            label.SetResourceReference(TextBlock.ForegroundProperty, ready ? "TextSecondary" : "StatusWarn");
        }

        // ============================= FILE SCANNER =============================

        private async void BtnPickFile_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new OpenFileDialog { Title = "Choose a file to scan" };
            if (dialog.ShowDialog() != true) return;
            await ScanFileAsync(dialog.FileName);
        }

        private async Task ScanFileAsync(string filePath)
        {
            TxtSelectedFile.Text = filePath;
            TxtSelectedFile.ToolTip = filePath;
            ScanResultsPanel.Children.Clear();
            BtnPickFile.IsEnabled = false;
            ScanBar.Visibility = Visibility.Visible;

            try
            {
                string fileName = Path.GetFileName(filePath);
                AddStatusLine(ScanResultsPanel, $"Computing SHA-256 hash for {fileName}...", "TextSecondary");

                string hash;
                try
                {
                    hash = await Task.Run(() => ComputeSha256(filePath));
                }
                catch (Exception ex)
                {
                    ScanResultsPanel.Children.Clear();
                    AddStatusLine(ScanResultsPanel, $"Could not read the file: {ex.Message}", "StatusDanger");
                    return;
                }

                ScanResultsPanel.Children.Clear();
                AddHashLine(ScanResultsPanel, hash);
                AddStatusLine(ScanResultsPanel, "Checking 70+ antivirus engines (VirusTotal) plus MalwareBazaar, YARAify and ThreatFox...", "TextSecondary");

                var vtTask = _virusTotal.CheckFileHashAsync(hash, _keys.VirusTotal);
                var mbTask = _malwareBazaar.CheckHashAsync(hash, _keys.MalwareBazaar);
                var yfyTask = _yaraify.CheckHashAsync(hash, _keys.AbuseCh);
                var tfTask = _threatFox.CheckHashAsync(hash, _keys.AbuseCh);
                await Task.WhenAll(vtTask, mbTask, yfyTask, tfTask);
                var vt = vtTask.Result;
                var mb = mbTask.Result;
                var yfy = yfyTask.Result;
                var tf = tfTask.Result;

                ScanResultsPanel.Children.Clear();
                AddHashLine(ScanResultsPanel, hash);
                RenderResult(ScanResultsPanel, vt);
                RenderResult(ScanResultsPanel, mb);
                RenderResult(ScanResultsPanel, yfy);
                RenderResult(ScanResultsPanel, tf);
                RenderOverallVerdict(ScanResultsPanel, vt, mb, yfy, tf);

                RegisterScanCompleted("File scan", fileName, vt, mb, yfy, tf);
            }
            finally
            {
                BtnPickFile.IsEnabled = true;
                ScanBar.Visibility = Visibility.Collapsed;
            }
        }

        private static string ComputeSha256(string filePath)
        {
            using var sha256 = SHA256.Create();
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20);
            return Convert.ToHexString(sha256.ComputeHash(stream)).ToLowerInvariant();
        }

        // ============================= URL CHECKER =============================

        private void TxtUrlInput_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter) BtnCheckUrl_Click(sender, e);
        }

        private async void BtnCheckUrl_Click(object sender, RoutedEventArgs e)
        {
            string url = TxtUrlInput.Text.Trim();
            if (string.IsNullOrWhiteSpace(url))
            {
                MessageBox.Show("Please enter a URL first.", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            if (!url.Contains("://")) url = "https://" + url;

            UrlResultsPanel.Children.Clear();
            AddStatusLine(UrlResultsPanel, "Querying URLhaus, ThreatFox and VirusTotal...", "TextSecondary");
            BtnCheckUrl.IsEnabled = false;
            UrlBar.Visibility = Visibility.Visible;

            try
            {
                var urlhausTask = _urlhaus.CheckUrlAsync(url, _keys.Urlhaus);
                var vtTask = _virusTotal.CheckUrlAsync(url, _keys.VirusTotal);
                var tfTask = _threatFox.CheckUrlAsync(url, _keys.AbuseCh);
                await Task.WhenAll(urlhausTask, vtTask, tfTask);
                var uh = urlhausTask.Result;
                var tf = tfTask.Result;
                var vt = vtTask.Result;

                UrlResultsPanel.Children.Clear();
                RenderResult(UrlResultsPanel, uh);
                RenderResult(UrlResultsPanel, vt);
                RenderResult(UrlResultsPanel, tf);
                RenderOverallVerdict(UrlResultsPanel, uh, vt, tf);

                RegisterScanCompleted("Link check", url, uh, vt, tf);
            }
            finally
            {
                BtnCheckUrl.IsEnabled = true;
                UrlBar.Visibility = Visibility.Collapsed;
            }
        }

        // ============================= SHARED RESULT RENDERING =============================
        // Colors are applied by resource key (SetResourceReference) so that results already on
        // screen change color immediately when the theme is switched.

        /// <summary>One verdict line. Online sources (ScanResult) and local engines (EngineResult) both convert to it.</summary>
        private readonly record struct ResultRow(string SourceName, bool Found, bool IsMalicious, bool Error, string? ErrorMessage, string Summary)
        {
            public static implicit operator ResultRow(ScanResult r) =>
                new(r.SourceName, r.Found, r.IsMalicious, r.Error, r.ErrorMessage, r.Summary);
            public static implicit operator ResultRow(EngineResult r) =>
                new(r.SourceName, r.Found, r.IsMalicious, r.Error, r.ErrorMessage, r.Summary);
        }

        private static string GetVerdictKind(params ResultRow[] results)
        {
            if (results.Any(r => r.IsMalicious)) return "Threat";
            if (results.Any(r => r.Error)) return "Warning";
            return "Clean";
        }

        private void RegisterScanCompleted(string kindLabel, string subject, params ResultRow[] results)
        {
            _lastScanTime = DateTime.Now;
            _threatsDetected += results.Count(r => r.IsMalicious);

            string kind = GetVerdictKind(results);
            _activity.Insert(0, new ActivityItem(
                subject,
                $"{kindLabel} · {_lastScanTime:HH:mm}",
                kind switch { "Threat" => "Threat found", "Warning" => "Incomplete", _ => "Clean" },
                kind));
            while (_activity.Count > 6) _activity.RemoveAt(_activity.Count - 1);

            UpdateHomeDashboard();
        }

        private static TextBlock MakeText(string text, string foregroundKey, double size = 13, FontWeight? weight = null)
        {
            var tb = new TextBlock { Text = text, FontSize = size, TextWrapping = TextWrapping.Wrap };
            if (weight.HasValue) tb.FontWeight = weight.Value;
            tb.SetResourceReference(TextBlock.ForegroundProperty, foregroundKey);
            return tb;
        }

        private static void AddStatusLine(Panel panel, string text, string foregroundKey)
        {
            var tb = MakeText(text, foregroundKey);
            tb.Margin = new Thickness(0, 0, 0, 10);
            panel.Children.Add(tb);
        }

        private static void AddHashLine(Panel panel, string hash)
        {
            var tb = MakeText($"SHA-256  {hash}", "TextSecondary", 12);
            tb.FontFamily = new FontFamily("Consolas");
            tb.Margin = new Thickness(0, 0, 0, 14);
            panel.Children.Add(tb);
        }

        private void RenderResult(Panel panel, ResultRow result)
        {
            string accentKey, softKey, tag, text;

            if (result.Error)
            {
                accentKey = "StatusWarn"; softKey = "WarnSoft"; tag = "Warning";
                text = result.ErrorMessage ?? "Unknown error";
            }
            else if (!result.Found)
            {
                accentKey = "TextSecondary"; softKey = "BgHover"; tag = "Unknown";
                text = result.Summary;
            }
            else if (result.IsMalicious)
            {
                accentKey = "StatusDanger"; softKey = "DangerSoft"; tag = "Threat";
                text = result.Summary;
            }
            else
            {
                accentKey = "StatusOk"; softKey = "OkSoft"; tag = "Clean";
                text = result.Summary;
            }

            var card = new Border { CornerRadius = new CornerRadius(12), Padding = new Thickness(16), Margin = new Thickness(0, 0, 0, 10) };
            card.SetResourceReference(Border.BackgroundProperty, "BgSubtle");

            var stack = new StackPanel();

            var header = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };

            var pill = new Border { CornerRadius = new CornerRadius(6), Padding = new Thickness(9, 3, 9, 3), Margin = new Thickness(0, 0, 12, 0) };
            pill.SetResourceReference(Border.BackgroundProperty, softKey);
            var pillText = MakeText(tag, accentKey, 12, FontWeights.Bold);
            pill.Child = pillText;
            header.Children.Add(pill);

            var source = MakeText(result.SourceName, "TextPrimary", 14, FontWeights.SemiBold);
            source.VerticalAlignment = VerticalAlignment.Center;
            header.Children.Add(source);

            stack.Children.Add(header);
            stack.Children.Add(MakeText(text, "TextPrimary"));

            card.Child = stack;
            panel.Children.Add(card);
        }

        private void RenderOverallVerdict(Panel panel, params ResultRow[] results)
        {
            string kind = GetVerdictKind(results);

            string text, accentKey, softKey, iconKey;
            switch (kind)
            {
                case "Threat":
                    text = "Threat detected. Do not open this file or link.";
                    accentKey = "StatusDanger"; softKey = "DangerSoft"; iconKey = "IconAlert";
                    break;
                case "Warning":
                    text = "Could not get a full verdict from every source. Check your internet connection and try again in a moment.";
                    accentKey = "StatusWarn"; softKey = "WarnSoft"; iconKey = "IconAlert";
                    break;
                default:
                    text = "No known threats found in the sources queried.";
                    accentKey = "StatusOk"; softKey = "OkSoft"; iconKey = "IconCheck";
                    break;
            }

            var banner = new Border { CornerRadius = new CornerRadius(12), Padding = new Thickness(16, 14, 16, 14), Margin = new Thickness(0, 6, 0, 0) };
            banner.SetResourceReference(Border.BackgroundProperty, softKey);

            var row = new StackPanel { Orientation = Orientation.Horizontal };
            var icon = new System.Windows.Shapes.Path
            {
                Data = (Geometry)FindResource(iconKey),
                Width = 18,
                Height = 18,
                Stretch = Stretch.Uniform,
                Margin = new Thickness(0, 0, 12, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            icon.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, accentKey);
            row.Children.Add(icon);

            var label = MakeText(text, accentKey, 14, FontWeights.SemiBold);
            label.VerticalAlignment = VerticalAlignment.Center;
            label.MaxWidth = 640;
            row.Children.Add(label);

            banner.Child = row;
            panel.Children.Add(banner);
        }

        // ============================= WHOIS LOOKUP =============================

        private readonly StringBuilder _whoisReport = new();

        private void TxtWhoisInput_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter) BtnWhois_Click(sender, e);
        }

        private async void BtnWhois_Click(object sender, RoutedEventArgs e)
        {
            string input = TxtWhoisInput.Text.Trim();
            if (input.Length == 0)
            {
                MessageBox.Show("Enter a domain or an IP address first (for example example.com or 8.8.8.8).",
                    "FC Shield", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            WhoisResultsPanel.Children.Clear();
            AddStatusLine(WhoisResultsPanel, "Looking up WHOIS data...", "TextSecondary");
            BtnWhois.IsEnabled = false;
            WhoisBar.Visibility = Visibility.Visible;

            try
            {
                var info = await _whois.LookupAsync(input);
                WhoisResultsPanel.Children.Clear();
                RenderWhois(info);
            }
            catch (Exception ex)
            {
                WhoisResultsPanel.Children.Clear();
                AddStatusLine(WhoisResultsPanel, $"The lookup failed: {ex.Message}", "StatusDanger");
            }
            finally
            {
                BtnWhois.IsEnabled = true;
                WhoisBar.Visibility = Visibility.Collapsed;
            }
        }

        private void RenderWhois(WhoisInfo info)
        {
            var panel = WhoisResultsPanel;
            _whoisReport.Clear();

            if (info.Error != null)
            {
                AddBanner(panel, info.Error, "Warning");
                return;
            }

            // ---- quick insights (domain age and expiry) ----
            bool flagged = false;
            if (info.Registered is DateTimeOffset reg)
            {
                double days = (DateTimeOffset.UtcNow - reg).TotalDays;
                if (days < 30)
                {
                    AddBanner(panel, $"This domain was registered only {Math.Max(0, (int)days)} day(s) ago. Newly registered domains are often used for phishing and scams, so be careful.", "Warning");
                    flagged = true;
                }
            }
            if (info.Expires is DateTimeOffset exp)
            {
                double left = (exp - DateTimeOffset.UtcNow).TotalDays;
                if (left < 0) { AddBanner(panel, "The registration of this domain has expired.", "Warning"); flagged = true; }
                else if (left < 30) { AddBanner(panel, $"The registration of this domain expires in {(int)left} day(s).", "Warning"); flagged = true; }
            }
            if (!flagged && info.Registered.HasValue)
                AddBanner(panel, $"Registered {FormatAge(info.Registered.Value)}. Nothing unusual in the registration data.", "Clean");

            // ---- registration card ----
            var rows = new List<(string Label, string Value)>();
            void Add(string label, string? value)
            {
                if (!string.IsNullOrWhiteSpace(value)) rows.Add((label, value!));
            }

            if (info.IsIp)
            {
                Add("IP address", info.Target);
                Add("Network name", info.NetName);
                Add("IP range", info.NetRange);
                Add("Network type", info.NetType);
                Add("Organization", info.NetOrg);
                Add("Location", info.NetCountry);
                Add("Registered", FormatDate(info.Registered));
                Add("Last updated", FormatDate(info.Updated));
                AddInfoCard(panel, "Network registration (WHOIS)", rows);
            }
            else
            {
                Add("Domain", info.RegisteredDomain ?? info.Target);
                Add("Registrar", info.Registrar);
                Add("Registered", FormatDate(info.Registered));
                Add("Last updated", FormatDate(info.Updated));
                Add("Expires", info.Expires is DateTimeOffset e2 ? $"{Day(e2)} ({FormatUntil(e2)})" : null);
                Add("Status", string.Join(", ", info.Status));
                Add("Name servers", string.Join("\n", info.NameServers));
                Add("DNSSEC", info.Dnssec);
                if (rows.Count > 1) AddInfoCard(panel, "Domain registration (WHOIS)", rows);
            }

            foreach (var note in info.Notes)
                AddStatusLine(panel, note, "TextSecondary");

            // ---- actions ----
            var actions = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 6, 0, 0) };

            var copy = new Button { Content = "Copy report", Style = (Style)FindResource("OutlineButton"), Margin = new Thickness(0, 0, 10, 0) };
            copy.Click += (_, _) =>
            {
                try { Clipboard.SetText(_whoisReport.ToString()); } catch { /* clipboard busy */ }
            };
            actions.Children.Add(copy);

            if (!info.IsIp)
            {
                string domain = info.Target;
                var block = new Button { Content = "Block this website", Style = (Style)FindResource("DangerButton") };
                block.Click += (_, _) => BlockDomainFromWhois(domain);
                actions.Children.Add(block);
            }
            panel.Children.Add(actions);
        }

        private void BlockDomainFromWhois(string domain)
        {
            try
            {
                _hostsFile.BlockDomain(domain);
                LoadBlockedSites();
                MessageBox.Show($"{domain} is now blocked on this PC.", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (UnauthorizedAccessException)
            {
                MessageBox.Show("Access denied. FC Shield needs Administrator rights to edit the hosts file.",
                    "Administrator rights required", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not block this website:\n{ex.Message}", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void AddInfoCard(Panel panel, string title, List<(string Label, string Value)> rows)
        {
            if (rows.Count == 0) return;

            var card = new Border { CornerRadius = new CornerRadius(12), Padding = new Thickness(16), Margin = new Thickness(0, 0, 0, 10) };
            card.SetResourceReference(Border.BackgroundProperty, "BgSubtle");

            var stack = new StackPanel();
            var heading = MakeText(title, "TextPrimary", 14, FontWeights.SemiBold);
            heading.Margin = new Thickness(0, 0, 0, 10);
            stack.Children.Add(heading);

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _whoisReport.AppendLine($"[{title}]");
            for (int i = 0; i < rows.Count; i++)
            {
                grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

                var label = MakeText(rows[i].Label, "TextSecondary", 12.5);
                label.Margin = new Thickness(0, 0, 12, 8);
                Grid.SetRow(label, i);

                var value = MakeText(rows[i].Value, "TextPrimary", 13);
                value.Margin = new Thickness(0, 0, 0, 8);
                Grid.SetRow(value, i);
                Grid.SetColumn(value, 1);

                grid.Children.Add(label);
                grid.Children.Add(value);
                _whoisReport.AppendLine($"{rows[i].Label}: {rows[i].Value.Replace("\n", ", ")}");
            }
            _whoisReport.AppendLine();

            stack.Children.Add(grid);
            card.Child = stack;
            panel.Children.Add(card);
        }

        /// <summary>A colored message box. kind is "Threat", "Warning" or "Clean".</summary>
        private void AddBanner(Panel panel, string text, string kind)
        {
            string accentKey, softKey, iconKey;
            switch (kind)
            {
                case "Threat":  accentKey = "StatusDanger"; softKey = "DangerSoft"; iconKey = "IconAlert"; break;
                case "Warning": accentKey = "StatusWarn";   softKey = "WarnSoft";   iconKey = "IconAlert"; break;
                default:        accentKey = "StatusOk";     softKey = "OkSoft";     iconKey = "IconCheck"; break;
            }

            var banner = new Border { CornerRadius = new CornerRadius(12), Padding = new Thickness(16, 14, 16, 14), Margin = new Thickness(0, 0, 0, 10) };
            banner.SetResourceReference(Border.BackgroundProperty, softKey);

            var row = new StackPanel { Orientation = Orientation.Horizontal };
            var icon = new System.Windows.Shapes.Path
            {
                Data = (Geometry)FindResource(iconKey),
                Width = 18,
                Height = 18,
                Stretch = Stretch.Uniform,
                Margin = new Thickness(0, 0, 12, 0),
                VerticalAlignment = VerticalAlignment.Center
            };
            icon.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, accentKey);
            row.Children.Add(icon);

            var label = MakeText(text, accentKey, 13.5, FontWeights.SemiBold);
            label.VerticalAlignment = VerticalAlignment.Center;
            label.MaxWidth = 680;
            row.Children.Add(label);

            banner.Child = row;
            panel.Children.Add(banner);
        }

        private static string Day(DateTimeOffset d) => d.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

        private static string? FormatDate(DateTimeOffset? d) => d is DateTimeOffset v ? $"{Day(v)} ({FormatAge(v)})" : null;

        private static string Plural(int n, string unit) => n == 1 ? $"1 {unit}" : $"{n} {unit}s";

        private static string FormatAge(DateTimeOffset since)
        {
            int days = (int)(DateTimeOffset.UtcNow - since).TotalDays;
            if (days < 1) return "today";
            if (days < 30) return Plural(days, "day") + " ago";
            if (days < 365) return Plural(days / 30, "month") + " ago";
            int years = days / 365, months = days % 365 / 30;
            return (months > 0 ? $"{Plural(years, "year")}, {Plural(months, "month")}" : Plural(years, "year")) + " ago";
        }

        private static string FormatUntil(DateTimeOffset until)
        {
            int days = (int)Math.Floor((until - DateTimeOffset.UtcNow).TotalDays);
            if (days < 0) return $"expired {Plural(-days, "day")} ago";
            if (days == 0) return "expires today";
            return "in " + Plural(days, "day");
        }

        // ============================= REAL-TIME PROTECTION =============================

        private void UpdateRealtimeUi()
        {
            bool on = _realtime.IsRunning;

            TxtRealtimeStatus.Text = on
                ? "Always on · watching " + string.Join(", ", _realtime.WatchedFolders.Select(Path.GetFileName)) + " for new files"
                : "Starting… FC Shield keeps retrying until the folders can be watched";

            DotRealtime.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, on ? "StatusOk" : "StatusWarn");
            DotSidebar.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, on ? "StatusOk" : "StatusWarn");
            TxtSidebarProtection.Text = on ? "Protection: On" : "Protection: Starting";
        }

        /// <summary>Raised by RealtimeProtectionService on a background thread for every file it checks.</summary>
        private void Realtime_FileChecked(object? sender, RealtimeCheckResult result)
        {
            Dispatcher.Invoke(() =>
            {
                ResultRow[] rows = { result.VirusTotal, result.MalwareBazaar, result.Yaraify, result.ThreatFox };
                RegisterScanCompleted("Real-time protection", result.FileName, rows);

                if (result.IsMalicious) ToastNotifier.ShowThreatDetected(result.FilePath);
            });
        }

        /// <summary>Raised by ToastNotifier on a background thread when the user taps "Keep it"
        /// or "Remove it" on a threat notification.</summary>
        private void ToastNotifier_Responded(string action, string filePath)
        {
            Dispatcher.Invoke(() =>
            {
                if (action != ToastNotifier.RemoveAction) return; // "Keep it": leave the file alone.

                try
                {
                    _realtime.Quarantine(filePath);
                    _activity.Insert(0, new ActivityItem(Path.GetFileName(filePath), "Removed to quarantine", "Quarantined", "Threat"));
                    while (_activity.Count > 6) _activity.RemoveAt(_activity.Count - 1);
                    UpdateHomeDashboard();
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"Could not remove the file:\n{ex.Message}", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            });
        }

        // ============================= AUTO-UPDATE =============================

        private async Task CheckForUpdatesAsync()
        {
            var update = await _updater.CheckForUpdateAsync();
            if (update == null) return;

            var choice = MessageBox.Show(
                "A new version of FC Shield is available on GitHub.\n\nUpdate now? FC Shield will close and reopen automatically.",
                "FC Shield update available",
                MessageBoxButton.YesNo,
                MessageBoxImage.Information);

            if (choice != MessageBoxResult.Yes) return;

            try
            {
                await _updater.ApplyUpdateAsync(update);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not install the update:\n{ex.Message}", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        // ============================= WEBSITE BLOCKER =============================

        private void LoadBlockedSites()
        {
            _blockedSites.Clear();
            try
            {
                foreach (var domain in _hostsFile.GetBlockedDomains())
                    _blockedSites.Add(domain);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not read the hosts file:\n{ex.Message}", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Warning);
            }

            TxtBlockedTitle.Text = _blockedSites.Count == 0 ? "Blocked websites" : $"Blocked websites ({_blockedSites.Count})";
            TxtNoBlocked.Visibility = _blockedSites.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            UpdateHomeDashboard();
        }

        private void TxtBlockDomain_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter) BtnBlockSite_Click(sender, e);
        }

        private void BtnBlockSite_Click(object sender, RoutedEventArgs e)
        {
            string domain = TxtBlockDomain.Text.Trim();
            if (string.IsNullOrWhiteSpace(domain))
            {
                MessageBox.Show("Type a website first (for example www.wikipedia.org).", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            try
            {
                _hostsFile.BlockDomain(domain);
                TxtBlockDomain.Text = "";
                LoadBlockedSites();
            }
            catch (UnauthorizedAccessException)
            {
                MessageBox.Show(
                    "Access denied. FC Shield needs Administrator rights to edit the hosts file. Restart the app and accept the permission prompt.",
                    "Administrator rights required", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not block this website:\n{ex.Message}", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void BtnUnblockSite_Click(object sender, RoutedEventArgs e)
        {
            var button = (Button)sender;
            string domain = (string)button.Tag;

            try
            {
                _hostsFile.UnblockDomain(domain);
                LoadBlockedSites();
            }
            catch (UnauthorizedAccessException)
            {
                MessageBox.Show(
                    "Access denied. FC Shield needs Administrator rights to edit the hosts file.",
                    "Administrator rights required", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not unblock this website:\n{ex.Message}", "FC Shield", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        // ============================= SECURITY TIPS =============================

        private void LoadSecurityTips()
        {
            string[] tips =
            {
                "Use a unique, long password for every account. A password manager makes this painless.",
                "Turn on two-factor authentication (2FA) everywhere it's offered, preferably with an authenticator app rather than SMS.",
                "Be suspicious of urgent emails asking you to click a link or open an attachment, even if they look like they're from someone you know.",
                "Keep Windows, your browser and your antivirus fully updated. Most malware exploits vulnerabilities that already have a patch.",
                "Keep offline or cloud backups of important files. It's the best defense against ransomware.",
                "Check a link's real destination before clicking (hover over it) and double-check the domain spelling.",
                "Only download software from official websites or stores, never from random search ads or pop-ups.",
                "Review browser extensions periodically and remove any you don't recognize or no longer use.",
                "Don't disable your antivirus or firewall to \"make a program work\". That's exactly what malware wants.",
                "When in doubt, scan the file or link with FC Shield (or virustotal.com) before opening it."
            };

            foreach (var tip in tips)
            {
                var card = new Border { CornerRadius = new CornerRadius(14), Padding = new Thickness(16), Margin = new Thickness(0, 0, 12, 12) };
                card.SetResourceReference(Border.BackgroundProperty, "BgCard");
                card.SetResourceReference(Border.BorderBrushProperty, "BorderSoft");
                card.BorderThickness = new Thickness(1);

                var row = new Grid();
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                var iconBox = new Border
                {
                    Width = 34,
                    Height = 34,
                    CornerRadius = new CornerRadius(10),
                    Margin = new Thickness(0, 0, 14, 0),
                    VerticalAlignment = VerticalAlignment.Top
                };
                iconBox.SetResourceReference(Border.BackgroundProperty, "AccentSoft");

                var icon = new System.Windows.Shapes.Path
                {
                    Data = (Geometry)FindResource("IconCheck"),
                    Width = 15,
                    Height = 15,
                    Stretch = Stretch.Uniform
                };
                icon.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, "Accent");
                iconBox.Child = icon;
                Grid.SetColumn(iconBox, 0);

                var text = MakeText(tip, "TextPrimary");
                text.VerticalAlignment = VerticalAlignment.Center;
                Grid.SetColumn(text, 1);

                row.Children.Add(iconBox);
                row.Children.Add(text);
                card.Child = row;
                TipsList.Items.Add(card);
            }
        }

        // ============================= DASHBOARD =============================

        private void UpdateHomeDashboard()
        {
            TxtStatThreats.Text = _threatsDetected.ToString();
            TxtStatBlocked.Text = _blockedSites.Count.ToString();
            TxtStatLastScan.Text = _lastScanTime.HasValue ? _lastScanTime.Value.ToString("HH:mm") : "Never";
            TxtNoActivity.Visibility = _activity.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

            bool threats = _threatsDetected > 0;
            string accentKey = threats ? "StatusDanger" : "StatusOk";
            string softKey = threats ? "DangerSoft" : "OkSoft";

            TxtHomeStatus.Text = threats ? "Threats were detected" : "You are protected";
            TxtHomeSubtitle.Text = threats
                ? $"{_threatsDetected} threat(s) found this session. Check Recent activity below and avoid opening the flagged items."
                : "No threats detected in this session. Scan a file or check a link whenever you're unsure.";

            HomeRing.SetResourceReference(System.Windows.Shapes.Shape.StrokeProperty, accentKey);
            HomeRing.SetResourceReference(UIElement.EffectProperty, threats ? "RingGlowDanger" : "RingGlowOk");
            HomeRingFill.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, softKey);
            HomeShieldIcon.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, accentKey);
            HomeBadge.SetResourceReference(Border.BackgroundProperty, accentKey);
            HomeBadgeIcon.Data = (Geometry)FindResource(threats ? "IconAlert" : "IconCheck");
        }
    }
}
