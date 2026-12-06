using System;
using System.IO;
using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using System.Windows;
using FCShield.Services;

namespace FCShield
{
    // Application entry point. All the feature logic lives in MainWindow.xaml.cs
    // and the Services/ classes. The only special behavior here is automatic
    // elevation: FC Shield needs Administrator rights to edit the Windows hosts
    // file (Site Blocker), so it asks Windows for a UAC prompt itself on startup
    // instead of relying on the exe's manifest (which breaks "dotnet run").
    public partial class App : Application
    {
        private static readonly string CrashLog =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FCShield", "crash.log");

        /// <summary>Writes the error to %AppData%\FCShield\crash.log and shows it, instead of dying silently.</summary>
        private static void ReportCrash(Exception ex)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(CrashLog)!);
                File.AppendAllText(CrashLog, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}]\n{ex}\n\n");
            }
            catch { }

            MessageBox.Show(
                "FC Shield could not start:\n\n" + ex.Message +
                (ex.InnerException != null ? "\n\n" + ex.InnerException.Message : "") +
                "\n\nFull details were saved to:\n" + CrashLog,
                "FC Shield error", MessageBoxButton.OK, MessageBoxImage.Error);
        }

        protected override void OnStartup(StartupEventArgs e)
        {
            DispatcherUnhandledException += (_, args) =>
            {
                ReportCrash(args.Exception);
                args.Handled = true;
                Shutdown();
            };
            AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            {
                if (args.ExceptionObject is Exception ex) ReportCrash(ex);
            };

            if (!IsRunningAsAdministrator())
            {
                bool relaunched = TryRelaunchAsAdministrator();

                if (!relaunched)
                {
                    // User clicked "No" on the UAC prompt, or elevation otherwise failed.
                    MessageBox.Show(
                        "FC Shield needs Administrator rights to manage the Website Blocker " +
                        "(it edits the Windows hosts file).\n\n" +
                        "Please allow the permission prompt next time it appears, or right-click " +
                        "FCShield.exe and choose \"Run as administrator\".",
                        "Administrator rights required",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                }

                // Either a new elevated instance is now starting, or the user declined.
                // Either way, this non-elevated instance must not continue running.
                Shutdown();
                return;
            }

            // Must be registered before any notification is shown, so Windows can route a
            // "Keep it" / "Remove it" click on a real-time protection notification back here.
            ToastNotifier.Start();

            // Load the saved theme BEFORE the main window is created (base.OnStartup opens it).
            try
            {
                ThemeManager.ApplySaved();
                base.OnStartup(e);
            }
            catch (Exception ex)
            {
                ReportCrash(ex);
                Shutdown();
            }
        }

        private static bool IsRunningAsAdministrator()
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }

        /// <summary>
        /// Relaunches the current executable with the "runas" verb, which makes
        /// Windows show the standard UAC consent prompt. Returns false if the user
        /// cancels the prompt or if relaunching fails for any other reason.
        /// </summary>
        private static bool TryRelaunchAsAdministrator()
        {
            try
            {
                string? exePath = Process.GetCurrentProcess().MainModule?.FileName;
                if (string.IsNullOrEmpty(exePath))
                    return false;

                var startInfo = new ProcessStartInfo(exePath)
                {
                    UseShellExecute = true,
                    Verb = "runas"
                };

                Process.Start(startInfo);
                return true;
            }
            catch (Win32Exception)
            {
                // ERROR_CANCELLED: the user clicked "No" on the UAC dialog.
                return false;
            }
            catch (Exception)
            {
                return false;
            }
        }
    }
}