using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace FCShield.Services
{
    public sealed record DiskInfo(string Name, long Total, long Free);

    /// <param name="Recommended">Ticked by default on the Clean up page.</param>
    /// <param name="Warning">Extra warning shown before cleaning (null when nothing special).</param>
    public sealed record CleanupCategory(string Id, string Name, string Description, bool Recommended, string? Warning = null);

    public sealed record CategoryScan(CleanupCategory Category, long Bytes, long Files);

    public sealed record CleanupScan(IReadOnlyList<CategoryScan> Items, DiskInfo Disk)
    {
        public long BytesOf(IEnumerable<string> ids)
        {
            var set = ids.ToHashSet();
            return Items.Where(i => set.Contains(i.Category.Id)).Sum(i => i.Bytes);
        }

        public long RecommendedBytes => Items.Where(i => i.Category.Recommended).Sum(i => i.Bytes);
    }

    public sealed record CleanupResult(long Freed, int FilesDeleted, int Skipped, IReadOnlyList<string> Notes);

    /// <summary>
    /// Clean up: finds and deletes junk that Windows and common apps leave behind. Files used by
    /// running programs can't be deleted and are skipped. Only cache/junk locations are touched:
    /// never documents, cookies, history, passwords or app settings.
    /// </summary>
    public static class CleanupService
    {
        private enum Kind { Folders, RecycleBin, Hibernation, WindowsOld }

        private sealed record Def(
            CleanupCategory Info, Kind Kind,
            Func<IEnumerable<string>>? Dirs = null,
            Func<IEnumerable<string>>? Files = null,
            TimeSpan? MinAge = null);

        // ---------------- well-known locations ----------------

        private static string Local => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        private static string Roaming => Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        private static string ProgData => Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        private static string Win => Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        private static string SysRoot => Path.GetPathRoot(Win) ?? @"C:\";

        public static IReadOnlyList<string> TempFolders()
        {
            var list = new List<string>();
            void Add(string? p)
            {
                if (string.IsNullOrWhiteSpace(p)) return;
                p = p.TrimEnd('\\', '/');
                if (!list.Contains(p, StringComparer.OrdinalIgnoreCase)) list.Add(p);
            }
            Add(Path.GetTempPath());
            Add(Path.Combine(Win, "Temp"));
            return list;
        }

        private static IEnumerable<string> BrowserCacheDirs()
        {
            string[] userDataRoots =
            {
                Path.Combine(Local, "Google", "Chrome", "User Data"),
                Path.Combine(Local, "Microsoft", "Edge", "User Data"),
                Path.Combine(Local, "BraveSoftware", "Brave-Browser", "User Data"),
                Path.Combine(Local, "Vivaldi", "User Data"),
            };
            string[] cacheNames = { "Cache", "Code Cache", "GPUCache" };

            foreach (var root in userDataRoots)
            {
                if (!Directory.Exists(root)) continue;
                IEnumerable<string> profiles;
                try
                {
                    profiles = Directory.EnumerateDirectories(root)
                        .Where(p => { var n = Path.GetFileName(p); return n == "Default" || n.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase); })
                        .ToList();
                }
                catch { continue; }

                foreach (var profile in profiles)
                    foreach (var name in cacheNames)
                        yield return Path.Combine(profile, name);
            }

            // Firefox keeps its disk cache in Local\...\Profiles\<profile>\cache2
            string ff = Path.Combine(Local, "Mozilla", "Firefox", "Profiles");
            if (Directory.Exists(ff))
            {
                List<string> profiles;
                try { profiles = Directory.EnumerateDirectories(ff).ToList(); } catch { profiles = new(); }
                foreach (var p in profiles) yield return Path.Combine(p, "cache2");
            }
        }

        private static IEnumerable<string> AppCacheDirs()
        {
            // Discord
            foreach (var n in new[] { "Cache", "Code Cache", "GPUCache" })
                yield return Path.Combine(Roaming, "discord", n);
            // Spotify (streaming cache only; offline downloads are not touched)
            yield return Path.Combine(Local, "Spotify", "Data");
            // Microsoft Teams (classic)
            foreach (var n in new[] { "Cache", "Code Cache", "GPUCache", "blob_storage", "tmp" })
                yield return Path.Combine(Roaming, "Microsoft", "Teams", n);
        }

        // ---------------- categories ----------------

        private static readonly IReadOnlyList<Def> Defs = new List<Def>
        {
            new(new("temp", "Temporary files", "The Temp folders (yours and C:\\Windows\\Temp). Files changed in the last hour are left alone.", true),
                Kind.Folders, Dirs: TempFolders, MinAge: TimeSpan.FromHours(1)),

            new(new("recycle", "Recycle Bin", "Everything that is currently in the Recycle Bin.", true),
                Kind.RecycleBin),

            new(new("wupdate", "Windows Update cleanup", "Downloaded installation files of updates that were already applied (SoftwareDistribution).", true),
                Kind.Folders, Dirs: () => new[] { Path.Combine(Win, "SoftwareDistribution", "Download") }),

            new(new("delivery", "Delivery Optimization files", "Update pieces Windows keeps to share with other PCs.", true),
                Kind.Folders, Dirs: () => new[]
                {
                    Path.Combine(Win, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
                    Path.Combine(Win, "SoftwareDistribution", "DeliveryOptimization"),
                }),

            new(new("thumbs", "Thumbnails", "Cached previews of pictures and videos shown in File Explorer. Windows rebuilds them when needed.", true),
                Kind.Folders, Files: () =>
                {
                    string dir = Path.Combine(Local, "Microsoft", "Windows", "Explorer");
                    return Directory.Exists(dir) ? Directory.EnumerateFiles(dir, "thumbcache_*.db").ToList() : new List<string>();
                }),

            new(new("wer", "Windows error reports", "Diagnostic logs created when an app or Windows crashes (WER).", true),
                Kind.Folders, Dirs: () => new[]
                {
                    Path.Combine(ProgData, "Microsoft", "Windows", "WER", "ReportArchive"),
                    Path.Combine(ProgData, "Microsoft", "Windows", "WER", "ReportQueue"),
                    Path.Combine(ProgData, "Microsoft", "Windows", "WER", "Temp"),
                    Path.Combine(Local, "Microsoft", "Windows", "WER"),
                }),

            new(new("dumps", "Memory dumps", "Large files created after a blue screen (MEMORY.DMP, Minidump) and app crash dumps.", true),
                Kind.Folders,
                Dirs: () => new[] { Path.Combine(Win, "Minidump"), Path.Combine(Local, "CrashDumps") },
                Files: () => new[] { Path.Combine(Win, "MEMORY.DMP") }),

            new(new("shaders", "DirectX shader cache", "Compiled graphics files for games and apps (also NVIDIA/AMD shader caches). They are recreated when needed.", true),
                Kind.Folders, Dirs: () => new[]
                {
                    Path.Combine(Local, "D3DSCache"),
                    Path.Combine(Local, "NVIDIA", "DXCache"),
                    Path.Combine(Local, "NVIDIA", "GLCache"),
                    Path.Combine(Local, "AMD", "DxCache"),
                }),

            new(new("store", "Microsoft Store cache", "Temporary data of the Microsoft Store (what WSReset clears).", true),
                Kind.Folders, Dirs: () => new[] { Path.Combine(Local, "Packages", "Microsoft.WindowsStore_8wekyb3d8bbwe", "LocalCache") }),

            new(new("browsers", "Browser cache", "Cache of Chrome, Edge, Brave, Vivaldi and Firefox. Passwords, cookies and history are not touched. Close the browsers first for best results.", true),
                Kind.Folders, Dirs: BrowserCacheDirs),

            new(new("appcache", "App cache (Discord, Spotify, Teams)", "Local cache files that grow with daily use. You stay signed in. Close the apps first for best results.", true),
                Kind.Folders, Dirs: AppCacheDirs),

            new(new("hiberfil", "Hibernation file (hiberfil.sys)", "Hidden file on the system drive that stores RAM when the PC hibernates.", false,
                    "Hibernation and Fast Startup will be turned off. You can turn them on again with 'powercfg /hibernate on'."),
                Kind.Hibernation),

            new(new("windowsold", "Previous Windows installation (Windows.old)", "Copy of the previous Windows version kept after a big update (often 10-30 GB).", false,
                    "After this you can no longer go back to the previous version of Windows. Removing it can take several minutes."),
                Kind.WindowsOld, Dirs: () => new[] { Path.Combine(SysRoot, "Windows.old") }),
        };

        public static IReadOnlyList<CleanupCategory> Categories { get; } = Defs.Select(d => d.Info).ToList();

        // ---------------- scan ----------------

        public static CleanupScan Scan()
        {
            var items = Defs.AsParallel().AsOrdered().Select(ScanOne).ToList();
            return new CleanupScan(items, GetDisk());
        }

        private static CategoryScan ScanOne(Def d)
        {
            try
            {
                switch (d.Kind)
                {
                    case Kind.RecycleBin:
                        var (b, n) = QueryRecycleBin();
                        return new CategoryScan(d.Info, b, n);

                    case Kind.Hibernation:
                        var hib = new FileInfo(Path.Combine(SysRoot, "hiberfil.sys"));
                        return hib.Exists ? new CategoryScan(d.Info, hib.Length, 1) : new CategoryScan(d.Info, 0, 0);

                    default:
                        long bytes = 0, files = 0;
                        foreach (var f in AllFiles(d))
                        {
                            try { bytes += f.Length; files++; } catch { }
                        }
                        return new CategoryScan(d.Info, bytes, files);
                }
            }
            catch
            {
                return new CategoryScan(d.Info, 0, 0);
            }
        }

        public static DiskInfo GetDisk()
        {
            string root = SysRoot;
            var d = new DriveInfo(root);
            return new DiskInfo(root.TrimEnd('\\'), d.TotalSize, d.AvailableFreeSpace);
        }

        private static IEnumerable<FileInfo> EnumerateFiles(string folder, TimeSpan? minAge)
        {
            if (!Directory.Exists(folder)) yield break;

            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint // never follow links/junctions
            };

            DateTime? cutoff = minAge.HasValue ? DateTime.UtcNow - minAge.Value : null;
            foreach (var f in new DirectoryInfo(folder).EnumerateFiles("*", options))
            {
                if (cutoff is null || f.LastWriteTimeUtc < cutoff) yield return f;
            }
        }

        private static IEnumerable<FileInfo> AllFiles(Def d)
        {
            if (d.Dirs != null)
                foreach (var dir in d.Dirs())
                    foreach (var f in EnumerateFiles(dir, d.MinAge))
                        yield return f;

            if (d.Files != null)
                foreach (var path in d.Files())
                {
                    var fi = new FileInfo(path);
                    if (fi.Exists) yield return fi;
                }
        }

        // ---------------- clean ----------------

        public static CleanupResult Clean(IEnumerable<string> ids)
        {
            var wanted = ids.ToHashSet();
            long freed = 0;
            int deleted = 0, skipped = 0;
            var notes = new List<string>();

            foreach (var d in Defs.Where(x => wanted.Contains(x.Info.Id)))
            {
                switch (d.Kind)
                {
                    case Kind.RecycleBin:
                    {
                        var (bytes, items) = QueryRecycleBin();
                        if (items > 0)
                        {
                            if (EmptyRecycleBin()) freed += bytes;
                            else notes.Add("The Recycle Bin could not be emptied.");
                        }
                        break;
                    }

                    case Kind.Hibernation:
                    {
                        var hib = new FileInfo(Path.Combine(SysRoot, "hiberfil.sys"));
                        if (!hib.Exists) break;
                        long size = hib.Length;
                        Run("powercfg.exe", "/hibernate off");
                        hib.Refresh();
                        if (!hib.Exists) { freed += size; notes.Add("Hibernation was turned off."); }
                        else notes.Add("Hibernation could not be turned off.");
                        break;
                    }

                    case Kind.WindowsOld:
                    {
                        string path = d.Dirs!().First();
                        if (!Directory.Exists(path)) break;
                        long before = ScanOne(d).Bytes;

                        // Windows.old is protected: take ownership, grant Administrators access, then delete.
                        Run("takeown.exe", $"/F \"{path}\" /R /A /D Y");
                        Run("icacls.exe", $"\"{path}\" /grant *S-1-5-32-544:F /T /C /Q");
                        Run("cmd.exe", $"/c rd /s /q \"{path}\"");

                        long after = Directory.Exists(path) ? ScanOne(d).Bytes : 0;
                        freed += Math.Max(0, before - after);
                        if (Directory.Exists(path)) notes.Add("Some of Windows.old could not be removed.");
                        break;
                    }

                    default:
                    {
                        foreach (var f in AllFiles(d).ToList())
                        {
                            try
                            {
                                long len = f.Length;
                                if (f.IsReadOnly) f.IsReadOnly = false;
                                f.Delete();
                                freed += len;
                                deleted++;
                            }
                            catch
                            {
                                skipped++; // in use or protected
                            }
                        }
                        if (d.Dirs != null)
                            foreach (var dir in d.Dirs())
                                DeleteEmptyDirectories(dir, isRoot: true, d.MinAge);
                        break;
                    }
                }
            }

            return new CleanupResult(freed, deleted, skipped, notes);
        }

        private static void DeleteEmptyDirectories(string path, bool isRoot, TimeSpan? minAge)
        {
            try
            {
                if (!Directory.Exists(path)) return;

                foreach (var dir in Directory.EnumerateDirectories(path))
                {
                    var info = new DirectoryInfo(dir);
                    if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                    DeleteEmptyDirectories(dir, isRoot: false, minAge);
                }

                bool oldEnough = minAge is null || Directory.GetLastWriteTimeUtc(path) < DateTime.UtcNow - minAge.Value;
                if (!isRoot && oldEnough && !Directory.EnumerateFileSystemEntries(path).Any())
                    Directory.Delete(path);
            }
            catch { }
        }

        private static int Run(string file, string args, int timeoutMs = 3_600_000)
        {
            try
            {
                using var p = Process.Start(new ProcessStartInfo(file, args)
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                if (p is null) return -1;
                p.OutputDataReceived += (_, _) => { };
                p.ErrorDataReceived += (_, _) => { };
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(true); } catch { }
                    return -1;
                }
                return p.ExitCode;
            }
            catch { return -1; }
        }

        // ---------------- Recycle Bin (Windows shell API) ----------------

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct SHQUERYRBINFO
        {
            public int cbSize;
            public long i64Size;
            public long i64NumItems;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHQueryRecycleBin(string? pszRootPath, ref SHQUERYRBINFO pSHQueryRBInfo);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHEmptyRecycleBin(IntPtr hwnd, string? pszRootPath, uint dwFlags);

        private const uint SHERB_NOCONFIRMATION = 0x1, SHERB_NOPROGRESSUI = 0x2, SHERB_NOSOUND = 0x4;

        private static (long Bytes, long Items) QueryRecycleBin()
        {
            try
            {
                var info = new SHQUERYRBINFO { cbSize = Marshal.SizeOf<SHQUERYRBINFO>() };
                return SHQueryRecycleBin(null, ref info) == 0 ? (info.i64Size, info.i64NumItems) : (0, 0);
            }
            catch { return (0, 0); }
        }

        private static bool EmptyRecycleBin()
        {
            try
            {
                return SHEmptyRecycleBin(IntPtr.Zero, null, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND) == 0;
            }
            catch { return false; }
        }

        // ---------------- formatting ----------------

        public static string Format(long bytes)
        {
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            double v = Math.Max(0, bytes);
            int i = 0;
            while (v >= 1024 && i < units.Length - 1) { v /= 1024; i++; }
            return i == 0 ? $"{v:0} {units[i]}" : $"{v:0.0} {units[i]}";
        }
    }
}
