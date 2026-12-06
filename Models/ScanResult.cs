namespace FCShield.Models
{
    /// <summary>
    /// Normalized result returned by any of the threat-intelligence services
    /// (VirusTotal, MalwareBazaar, URLhaus), so the UI can render them the same way.
    /// </summary>
    public class ScanResult
    {
        public string SourceName { get; set; } = "";
        public bool Found { get; set; }
        public bool IsMalicious { get; set; }
        public int Positives { get; set; }
        public int TotalEngines { get; set; }
        public string Summary { get; set; } = "";
        public string RawInfo { get; set; } = "";
        public bool Error { get; set; }
        public string? ErrorMessage { get; set; }
    }
}
