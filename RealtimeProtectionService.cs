using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using FCShield.Models;

namespace FCShield.Services
{
    /// <summary>
    /// Watches one or more folders (Downloads by default) and automatically checks every new
    /// file that appears in them against the same threat-intelligence sources used by the
    /// File Scanner (VirusTotal, MalwareBazaar, YARAify, ThreatFox). Raises <see cref="FileChecked"/>
    /// for every file it checks (clean or not), so the UI can log it and warn the user.
    /// It is always on (it cannot be disabled). Which folders it watches is saved to
    /// %AppData%\FCShield\realtime.json and restored automatically next time the app starts.
    /// </summary>
    public sealed class RealtimeProtectionService : IDisposable
    {
        private readonly VirusTotalService _virusTotal;
        private readonly MalwareBazaarService _malwareBazaar;
        private readonly YarifyService _yaraify;
        private readonly ThreatFoxService _threatFox;
        private readonly ApiKeyStore _keys;

        private readonly List<FileSystemWatcher> _watchers = new();
        private readonly HashSet<string> _inFlight = new(StringComparer.OrdinalIgnoreCase);
        private readonly object _inFlightLock = new();

        private static readonly string ConfigPath =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FCShield", "realtime.json");

        private static readonly string QuarantineRoot =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FCShield", "Quarantine");

        private static readonly string QuarantineManifestPath = Path.Combine(QuarantineRoot, "manifest.json");

        // Files that are still being written (e.g. a download in progress) commonly use one
        // of these extensions. Skipping them avoids hashing a half-written file.
        private static readonly string[] IgnoredExtensions = { ".tmp", ".crdownload", ".part", ".partial", ".download" };

        public bool IsRunning { get; private set; }
        public IReadOnlyList<string> WatchedFolders { get; private set; } = Array.Empty<string>();

        /// <summary>Fired once a new file has been hashed and checked. NOT raised on the UI thread
        /// -- handlers must marshal back via Dispatcher before touching any UI element.</summary>
        public event EventHandler<RealtimeCheckResult>? FileChecked;

        public RealtimeProtectionService(VirusTotalService virusTotal, MalwareBazaarService malwareBazaar,
            YarifyService yaraify, ThreatFoxService threatFox, ApiKeyStore keys)
        {
            _virusTotal = virusTotal;
            _malwareBazaar = malwareBazaar;
            _yaraify = yaraify;
            _threatFox = threatFox;
            _keys = keys;
        }

        public static string DefaultFolder =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");

        // ============================= START / STOP =============================

        /// <summary>Starts watching. With no argument, resumes the folders saved from last time
        /// (or Downloads, the first time ever). Always persists the resulting on/off state.</summary>
        public void Start(IEnumerable<string>? folders = null)
        {
            StopWatchers();

            var requested = (folders ?? LoadFolders()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (requested.Count == 0) requested.Add(DefaultFolder);

            var active = new List<string>();
            foreach (var folder in requested)
            {
                try
                {
                    Directory.CreateDirectory(folder); // Downloads normally exists already; harmless otherwise.
                }
                catch
                {
                    continue; // Invalid or inaccessible path: skip it rather than fail the whole feature.
                }

                var watcher = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = false,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite
                };
                watcher.Created += OnFileEvent;
                watcher.Renamed += OnFileEvent;

                try
                {
                    watcher.EnableRaisingEvents = true;
                }
                catch
                {
                    watcher.Dispose();
                    continue;
                }

                _watchers.Add(watcher);
                active.Add(folder);
            }

            WatchedFolders = active;
            IsRunning = _watchers.Count > 0;
            SaveSettings(IsRunning, active);
        }

        // Real-time protection cannot be switched off by the user, so there is no public Stop().
        // It only stops internally (when restarting, or when the app closes) and never saves
        // an "off" state, so it always comes back on at the next launch.
        private void StopWatchers()
        {
            foreach (var watcher in _watchers)
            {
                watcher.EnableRaisingEvents = false;
                watcher.Dispose();
            }
            _watchers.Clear();
            IsRunning = false;
        }

        public void Dispose() => StopWatchers();

        // ============================= FILE EVENTS =============================

        private void OnFileEvent(object sender, FileSystemEventArgs e)
        {
            string path = e.FullPath;

            string ext = Path.GetExtension(path);
            if (IgnoredExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase)) return;
            if (path.StartsWith(QuarantineRoot, StringComparison.OrdinalIgnoreCase)) return;

            // Created and Renamed can both fire for the same download in quick succession;
            // make sure only one check runs per path at a time.
            lock (_inFlightLock)
            {
                if (!_inFlight.Add(path)) return;
            }

            _ = Task.Run(() => ProcessFileAsync(path));
        }

        private async Task ProcessFileAsync(string path)
        {
            try
            {
                if (!await WaitUntilReadableAsync(path)) return; // still locked/being written, or it vanished
                if (Directory.Exists(path)) return;              // a folder was created, not a file

                string hash;
                try
                {
                    hash = ComputeSha256(path);
                }
                catch
                {
                    return; // disappeared or still locked by something else; skip quietly
                }

                var vtTask = _virusTotal.CheckFileHashAsync(hash, _keys.VirusTotal);
                var mbTask = _malwareBazaar.CheckHashAsync(hash, _keys.MalwareBazaar);
                var yfyTask = _yaraify.CheckHashAsync(hash, _keys.AbuseCh);
                var tfTask = _threatFox.CheckHashAsync(hash, _keys.AbuseCh);
                await Task.WhenAll(vtTask, mbTask, yfyTask, tfTask);

                FileChecked?.Invoke(this, new RealtimeCheckResult(path, hash, vtTask.Result, mbTask.Result, yfyTask.Result, tfTask.Result));
            }
            finally
            {
                lock (_inFlightLock) _inFlight.Remove(path);
            }
        }

        /// <summary>Polls until the file can be opened for shared reading (i.e. nothing still has
        /// an exclusive write lock on it), or gives up after <paramref name="timeoutMs"/>.</summary>
        private static async Task<bool> WaitUntilReadableAsync(string path, int timeoutMs = 15000)
        {
            var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            while (DateTime.UtcNow < deadline)
            {
                if (!File.Exists(path)) return false;
                try
                {
                    using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                    return true;
                }
                catch (IOException)
                {
                    await Task.Delay(400);
                }
                catch
                {
                    return false; // e.g. access denied: not ours to check
                }
            }
            return false;
        }

        private static string ComputeSha256(string filePath)
        {
            using var sha256 = SHA256.Create();
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20);
            return Convert.ToHexString(sha256.ComputeHash(stream)).ToLowerInvariant();
        }

        // ============================= QUARANTINE =============================

        /// <summary>Moves a file into FC Shield's quarantine folder so it can no longer run,
        /// and remembers where it came from in case it ever needs to be restored.</summary>
        public string Quarantine(string filePath)
        {
            Directory.CreateDirectory(QuarantineRoot);

            string quarantinedName = $"{Guid.NewGuid():N}{Path.GetExtension(filePath)}.quarantined";
            string destination = Path.Combine(QuarantineRoot, quarantinedName);
            File.Move(filePath, destination, overwrite: false);

            var manifest = LoadQuarantineManifest();
            manifest[quarantinedName] = new QuarantineEntry(filePath, DateTime.Now);
            SaveQuarantineManifest(manifest);

            return destination;
        }

        private sealed record QuarantineEntry(string OriginalPath, DateTime QuarantinedAt);

        private static Dictionary<string, QuarantineEntry> LoadQuarantineManifest()
        {
            try
            {
                if (File.Exists(QuarantineManifestPath))
                    return JsonSerializer.Deserialize<Dictionary<string, QuarantineEntry>>(File.ReadAllText(QuarantineManifestPath))
                           ?? new();
            }
            catch { }
            return new();
        }

        private static void SaveQuarantineManifest(Dictionary<string, QuarantineEntry> manifest)
        {
            try
            {
                Directory.CreateDirectory(QuarantineRoot);
                File.WriteAllText(QuarantineManifestPath, JsonSerializer.Serialize(manifest));
            }
            catch { }
        }

        // ============================= SETTINGS PERSISTENCE =============================

        private sealed record Settings(bool Enabled, List<string> Folders);

        // Real-time protection is always on; kept for compatibility with older realtime.json files.
        public static bool LoadEnabled() => true;

        public static List<string> LoadFolders()
        {
            var folders = LoadSettings()?.Folders;
            return folders is { Count: > 0 } ? folders : new List<string> { DefaultFolder };
        }

        private static Settings? LoadSettings()
        {
            try
            {
                if (File.Exists(ConfigPath))
                    return JsonSerializer.Deserialize<Settings>(File.ReadAllText(ConfigPath));
            }
            catch { }
            return null;
        }

        private static void SaveSettings(bool enabled, IReadOnlyList<string> folders)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
                File.WriteAllText(ConfigPath, JsonSerializer.Serialize(new Settings(enabled, folders.ToList())));
            }
            catch { }
        }
    }

    /// <summary>Result of one automatic real-time check.</summary>
    public sealed record RealtimeCheckResult(
        string FilePath, string Hash, ScanResult VirusTotal, ScanResult MalwareBazaar, EngineResult Yaraify, EngineResult ThreatFox)
    {
        public string FileName => Path.GetFileName(FilePath);
        public bool IsMalicious => VirusTotal.IsMalicious || MalwareBazaar.IsMalicious || Yaraify.IsMalicious || ThreatFox.IsMalicious;
    }
}
