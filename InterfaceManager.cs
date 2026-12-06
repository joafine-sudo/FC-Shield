using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FCShield.Services
{
    public enum SidebarSide { Left, Right }
    public enum SidebarSize { Full, Compact }
    public enum QuickLinksPlace { Sidebar, TopBar }
    public enum SpacingMode { Comfortable, Compact }

    public sealed class InterfaceSettings
    {
        public SidebarSide Sidebar { get; set; } = SidebarSide.Left;
        public SidebarSize SidebarSize { get; set; } = SidebarSize.Full;
        public QuickLinksPlace QuickLinks { get; set; } = QuickLinksPlace.Sidebar;
        public SpacingMode Spacing { get; set; } = SpacingMode.Comfortable;
    }

    /// <summary>Loads/saves the layout choices made on the Interface page (%AppData%\FCShield\interface.json).</summary>
    public static class InterfaceManager
    {
        private static readonly string Path_ =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "FCShield", "interface.json");

        private static readonly JsonSerializerOptions Options = new()
        {
            WriteIndented = true,
            Converters = { new JsonStringEnumConverter() }
        };

        public static InterfaceSettings Current { get; private set; } = Load();

        private static InterfaceSettings Load()
        {
            try
            {
                if (File.Exists(Path_))
                    return JsonSerializer.Deserialize<InterfaceSettings>(File.ReadAllText(Path_), Options) ?? new();
            }
            catch { }
            return new();
        }

        public static void Save()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path_)!);
                File.WriteAllText(Path_, JsonSerializer.Serialize(Current, Options));
            }
            catch { }
        }

        public static void Reset()
        {
            Current = new InterfaceSettings();
            Save();
        }
    }
}
