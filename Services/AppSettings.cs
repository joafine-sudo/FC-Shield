using System;
using System.IO;
using System.Text.Json;

namespace FCShield.Services
{
    /// <summary>
    /// Stores the user's own API keys locally on disk (%AppData%\FCShield\settings.json).
    /// FC Shield does NOT ship with embedded API keys: VirusTotal, MalwareBazaar and
    /// URLhaus all require every user/app to register for their own free key, and their
    /// terms of service forbid redistributing a shared key inside an application.
    /// Get free keys at:
    ///   VirusTotal     -> https://www.virustotal.com/gui/my-apikey
    ///   MalwareBazaar   -> https://bazaar.abuse.ch/account/api/
    ///   URLhaus         -> https://urlhaus.abuse.ch/api/#auth (Auth-Key, same abuse.ch account)
    /// </summary>
    public class AppSettingsData
    {
        public string VirusTotalApiKey { get; set; } = "";
        public string MalwareBazaarApiKey { get; set; } = "";
        public string UrlhausAuthKey { get; set; } = "";
    }

    public static class AppSettings
    {
        private static readonly string FolderPath =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FCShield");

        private static readonly string FilePath = Path.Combine(FolderPath, "settings.json");

        public static AppSettingsData Load()
        {
            try
            {
                if (File.Exists(FilePath))
                {
                    var json = File.ReadAllText(FilePath);
                    var data = JsonSerializer.Deserialize<AppSettingsData>(json);
                    if (data != null) return data;
                }
            }
            catch
            {
                // Ignore corrupt settings file and fall back to empty defaults.
            }
            return new AppSettingsData();
        }

        public static void Save(AppSettingsData data)
        {
            Directory.CreateDirectory(FolderPath);
            var json = JsonSerializer.Serialize(data, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(FilePath, json);
        }
    }
}
