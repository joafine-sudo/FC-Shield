using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Windows;

namespace FCShield.Services
{
    public sealed record UpdateInfo(string DownloadUrl, string AssetUpdatedAt, long Size);

    /// <summary>
    /// Checks the FC Shield GitHub release for a newer FCShield.exe and can replace the running
    /// executable with it. The release used is a single, continuously-updated tag
    /// (github.com/joafine-sudo/FC-Shield/releases/tag/antivirus), so "newer" is decided by
    /// comparing the asset's last-modified timestamp to the one FC Shield recorded the last
    /// time it updated itself (%AppData%\FCShield\update.json).
    /// </summary>
    public sealed class UpdateService
    {
        private const string ReleaseApiUrl = "https://api.github.com/repos/joafine-sudo/FC-Shield/releases/tags/antivirus";
        private const string AssetName = "FCShield.exe";

        private static readonly string StatePath =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FCShield", "update.json");

        private static readonly HttpClient Http = CreateClient();

        private static HttpClient CreateClient()
        {
            var client = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
            client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("FCShield", "1.0"));
            client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            return client;
        }

        /// <summary>Returns update info if GitHub has a newer FCShield.exe than the one FC Shield
        /// last installed, or null if there's nothing new (or the check failed, e.g. no internet).</summary>
        public async Task<UpdateInfo?> CheckForUpdateAsync()
        {
            try
            {
                using var response = await Http.GetAsync(ReleaseApiUrl);
                if (!response.IsSuccessStatusCode) return null;

                using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                if (!json.RootElement.TryGetProperty("assets", out var assets)) return null;

                foreach (var asset in assets.EnumerateArray())
                {
                    if (!asset.TryGetProperty("name", out var nameProp) || nameProp.GetString() != AssetName) continue;

                    string downloadUrl = asset.GetProperty("browser_download_url").GetString()!;
                    string updatedAt = asset.GetProperty("updated_at").GetString()!;
                    long size = asset.GetProperty("size").GetInt64();

                    if (LoadLastSeenUpdatedAt() == updatedAt) return null; // already on this build
                    return new UpdateInfo(downloadUrl, updatedAt, size);
                }
            }
            catch
            {
                // No internet, GitHub unreachable, rate-limited, etc. Fail silently; this is a
                // background check, not something that should interrupt the user with an error.
            }
            return null;
        }

        /// <summary>Downloads the new FCShield.exe and relaunches FC Shield as that build in
        /// place of the one currently running. The current process exits as part of this.</summary>
        public async Task ApplyUpdateAsync(UpdateInfo update)
        {
            string? currentExe = Process.GetCurrentProcess().MainModule?.FileName;
            if (string.IsNullOrEmpty(currentExe))
                throw new InvalidOperationException("Could not determine FC Shield's own executable path.");

            byte[] data = await Http.GetByteArrayAsync(update.DownloadUrl);
            if (data.LongLength < 1024)
                throw new InvalidOperationException("The downloaded update looks incomplete.");

            string tempExe = Path.Combine(Path.GetTempPath(), $"FCShield_update_{Guid.NewGuid():N}.exe");
            await File.WriteAllBytesAsync(tempExe, data);

            SaveLastSeenUpdatedAt(update.AssetUpdatedAt);

            // A running .exe can't overwrite itself, so a tiny helper script does the swap:
            // wait a moment for this process to exit, replace the exe, relaunch it, then
            // delete itself. FC Shield already runs elevated, so the script inherits that and
            // can overwrite the exe wherever it's installed (e.g. Program Files).
            string script = Path.Combine(Path.GetTempPath(), $"fcshield_update_{Guid.NewGuid():N}.bat");
            File.WriteAllText(script,
                "@echo off\r\n" +
                "ping -n 3 127.0.0.1 > nul\r\n" +
                $"move /y \"{tempExe}\" \"{currentExe}\" > nul\r\n" +
                $"start \"\" \"{currentExe}\"\r\n" +
                "del \"%~f0\"\r\n");

            Process.Start(new ProcessStartInfo(script) { UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden });
            Application.Current.Shutdown();
        }

        private static string? LoadLastSeenUpdatedAt()
        {
            try
            {
                if (File.Exists(StatePath))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(StatePath));
                    return doc.RootElement.TryGetProperty("lastSeenUpdatedAt", out var v) ? v.GetString() : null;
                }
            }
            catch { }
            return null;
        }

        private static void SaveLastSeenUpdatedAt(string updatedAt)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(StatePath)!);
                File.WriteAllText(StatePath, JsonSerializer.Serialize(new { lastSeenUpdatedAt = updatedAt }));
            }
            catch { }
        }
    }
}
