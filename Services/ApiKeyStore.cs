using System;
using System.Collections.Generic;
using System.IO;

namespace FCShield.Services
{
    /// <summary>
    /// Reads the API keys from plain text files inside the "apikeys" folder:
    ///   virustotal.txt, all-abuse.ch.txt (and optionally malwarebaazar.txt, urlhaus.txt)
    /// Each file only needs to contain the key (first non-empty line is used).
    /// </summary>
    public sealed class ApiKeyStore
    {
        // Folder given by the developer. If it doesn't exist (e.g. on another PC),
        // an "apikeys" folder next to the app (or in a parent folder of it) is used instead.
        public const string DefaultFolder = @"C:\Users\joaqu\Downloads\FCShield\FCShield\apikeys";

        public string VirusTotal { get; private set; } = "";
        public string MalwareBazaar { get; private set; } = "";
        public string Urlhaus { get; private set; } = "";

        /// <summary>The single abuse.ch key (all-abuse.ch.txt). Used by YARAify and ThreatFox, and as fallback for MalwareBazaar and URLhaus.</summary>
        public string AbuseCh { get; private set; } = "";

        /// <summary>The folder the keys were read from, or null if no apikeys folder was found.</summary>
        public string? Folder { get; private set; }

        public static ApiKeyStore Load()
        {
            var store = new ApiKeyStore { Folder = FindFolder() };
            if (store.Folder == null) return store;

            store.VirusTotal    = ReadKey(store.Folder, "virustotal.txt");
            store.MalwareBazaar = ReadKey(store.Folder, "malwarebaazar.txt", "malwarebazaar.txt");
            store.Urlhaus       = ReadKey(store.Folder, "urlhaus.txt");

            // One key works for every abuse.ch platform.
            store.AbuseCh = ReadKey(store.Folder, "all-abuse.ch.txt", "all-abuse.ch");
            if (store.MalwareBazaar.Length == 0) store.MalwareBazaar = store.AbuseCh;
            if (store.Urlhaus.Length == 0) store.Urlhaus = store.AbuseCh;
            return store;
        }

        private static string? FindFolder()
        {
            var candidates = new List<string> { DefaultFolder };

            // dotnet run / Visual Studio start the exe from bin\Debug\net8.0-windows,
            // so walk up a few levels looking for "apikeys" in the project folder.
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            for (int i = 0; i < 6 && dir != null; i++, dir = dir.Parent)
                candidates.Add(Path.Combine(dir.FullName, "apikeys"));

            string? firstExisting = null;
            foreach (var candidate in candidates)
            {
                if (!Directory.Exists(candidate)) continue;
                firstExisting ??= candidate;
                if (Directory.GetFiles(candidate, "*.txt").Length > 0) return candidate;
            }
            return firstExisting;
        }

        private static string ReadKey(string folder, params string[] fileNames)
        {
            foreach (var name in fileNames)
            {
                string path = Path.Combine(folder, name);
                if (!File.Exists(path)) continue;

                try
                {
                    foreach (var line in File.ReadLines(path))
                    {
                        string key = line.Trim().Trim('"', '\'').Trim();
                        if (key.Length > 0) return key;
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            return "";
        }
    }
}
