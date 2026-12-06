using System.Collections.Concurrent;
using System.IO;
using Microsoft.Toolkit.Uwp.Notifications;

namespace FCShield.Services
{
    /// <summary>
    /// Shows a native Windows notification (Action Center) with "Keep it" and "Remove it"
    /// buttons when real-time protection flags a new file, instead of a MessageBox.
    /// Call <see cref="Start"/> once, early at app startup (before any notification is shown),
    /// so Windows can route a button click back into the app. This uses the simple,
    /// foreground-activation model for unpackaged desktop apps: button clicks are only
    /// delivered while FC Shield is running, which is already required for real-time
    /// protection to be scanning in the first place.
    /// </summary>
    public static class ToastNotifier
    {
        public const string KeepAction = "keep";
        public const string RemoveAction = "remove";

        // Keeps the full file path out of the notification's arguments (which Windows stores
        // as plain text) -- only a short id travels with the toast.
        private static readonly ConcurrentDictionary<string, string> PendingFiles = new();

        /// <summary>Raised when the user taps "Keep it" or "Remove it" on a threat notification.
        /// NOT raised on the UI thread -- handlers must marshal back via Dispatcher.</summary>
        public static event Action<string /* KeepAction or RemoveAction */, string /* file path */>? Responded;

        public static void Start()
        {
            ToastNotificationManagerCompat.OnActivated += toastArgs =>
            {
                var args = ToastArguments.Parse(toastArgs.Argument);
                if (!args.TryGetValue("action", out var action)) return;
                if (!args.TryGetValue("id", out var id)) return;
                if (!PendingFiles.TryRemove(id, out var filePath)) return;

                Responded?.Invoke(action, filePath);
            };
        }

        /// <summary>Shows the threat notification for one file.</summary>
        public static void ShowThreatDetected(string filePath)
        {
            string id = Guid.NewGuid().ToString("N");
            PendingFiles[id] = filePath;

            new ToastContentBuilder()
                .AddText("FC Shield — possible threat detected")
                .AddText($"A new file was flagged as suspicious: {Path.GetFileName(filePath)}")
                .AddButton(new ToastButton()
                    .SetContent("Keep it")
                    .AddArgument("action", KeepAction)
                    .AddArgument("id", id))
                .AddButton(new ToastButton()
                    .SetContent("Remove it")
                    .AddArgument("action", RemoveAction)
                    .AddArgument("id", id))
                .Show();
        }
    }
}
