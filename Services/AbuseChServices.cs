using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace FCShield.Services
{
    /// <summary>Result of an abuse.ch source (YARAify, ThreatFox). Same fields the UI needs as the other sources.</summary>
    public sealed record EngineResult(string SourceName, bool Found, bool IsMalicious, bool Error, string? ErrorMessage, string Summary)
    {
        public static EngineResult Clean(string source, string summary) => new(source, true, false, false, null, summary);
        public static EngineResult Threat(string source, string summary) => new(source, true, true, false, null, summary);
        public static EngineResult NotFound(string source, string summary) => new(source, false, false, false, null, summary);
        public static EngineResult Failed(string source, string message) => new(source, false, false, true, message, message);
    }

    /// <summary>Shared POST helper. All abuse.ch platforms use the same "Auth-Key" header with the same key.</summary>
    internal static class AbuseChClient
    {
        private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(25) };

        public const string MissingKey = "abuse.ch key missing. Put it in the apikeys folder as all-abuse.ch.txt, then press Reload keys.";

        public static async Task<JsonDocument> PostAsync(string url, string key, object body)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json")
            };
            req.Headers.Add("Auth-Key", key);
            using var resp = await Http.SendAsync(req);
            string text = await resp.Content.ReadAsStringAsync();
            if (!resp.IsSuccessStatusCode)
                throw new HttpRequestException($"HTTP {(int)resp.StatusCode}" + (resp.StatusCode == System.Net.HttpStatusCode.Unauthorized ? " (check the abuse.ch key)" : ""));
            return JsonDocument.Parse(text);
        }

        public static string Status(JsonElement root) =>
            root.TryGetProperty("query_status", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString() ?? "" : "";

        public static string Str(JsonElement e, string name) =>
            e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
    }

    /// <summary>YARAify (https://yaraify.abuse.ch/api/): looks a file hash up in the YARA / ClamAV scan results of abuse.ch.</summary>
    public sealed class YarifyService
    {
        public const string Name = "YARAify";
        private const string Endpoint = "https://yaraify-api.abuse.ch/api/v1/";

        public async Task<EngineResult> CheckHashAsync(string sha256, string key)
        {
            if (string.IsNullOrWhiteSpace(key)) return EngineResult.Failed(Name, AbuseChClient.MissingKey);
            try
            {
                using var doc = await AbuseChClient.PostAsync(Endpoint, key, new { query = "lookup_hash", search_term = sha256 });
                var root = doc.RootElement;
                string status = AbuseChClient.Status(root);

                if (status == "no_results") return EngineResult.NotFound(Name, "This file hash is not in YARAify.");
                if (status != "ok") return EngineResult.Failed(Name, $"YARAify answered: {status}.");

                var rules = new HashSet<string>();
                var clam = new HashSet<string>();
                if (root.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in data.EnumerateArray())
                    {
                        Collect(item, rules, clam);
                        if (item.TryGetProperty("tasks", out var tasks) && tasks.ValueKind == JsonValueKind.Array)
                            foreach (var task in tasks.EnumerateArray()) Collect(task, rules, clam);
                    }
                }

                if (rules.Count == 0 && clam.Count == 0)
                    return EngineResult.Clean(Name, "Known to YARAify, with no YARA or ClamAV detections.");

                var parts = new List<string>();
                if (rules.Count > 0) parts.Add($"{rules.Count} YARA rule(s): {string.Join(", ", rules.Take(6))}");
                if (clam.Count > 0) parts.Add($"ClamAV: {string.Join(", ", clam.Take(4))}");
                return EngineResult.Threat(Name, "Matched " + string.Join("; ", parts));
            }
            catch (Exception ex)
            {
                return EngineResult.Failed(Name, "YARAify could not be queried: " + ex.Message);
            }
        }

        private static void Collect(JsonElement e, HashSet<string> rules, HashSet<string> clam)
        {
            if (e.ValueKind != JsonValueKind.Object) return;
            if (e.TryGetProperty("static_results", out var sr) && sr.ValueKind == JsonValueKind.Array)
                foreach (var r in sr.EnumerateArray())
                {
                    string n = AbuseChClient.Str(r, "rule_name");
                    if (n.Length > 0) rules.Add(n);
                }
            if (e.TryGetProperty("clamav_results", out var cr) && cr.ValueKind == JsonValueKind.Array)
                foreach (var c in cr.EnumerateArray())
                    if (c.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(c.GetString())) clam.Add(c.GetString()!);
        }
    }

    /// <summary>ThreatFox (https://threatfox.abuse.ch/api/): indicators of compromise (hashes, URLs, domains, IPs) tied to malware.</summary>
    public sealed class ThreatFoxService
    {
        public const string Name = "ThreatFox";
        private const string Endpoint = "https://threatfox-api.abuse.ch/api/v1/";

        public Task<EngineResult> CheckHashAsync(string hash, string key) =>
            QueryAsync(key, new { query = "search_hash", hash }, "This file hash is not in ThreatFox.");

        public async Task<EngineResult> CheckUrlAsync(string url, string key)
        {
            var result = await QueryAsync(key, new { query = "search_ioc", search_term = url }, "");
            if (result.Found || result.Error) return result;

            // Not listed as a full URL: try the host name too.
            if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
            {
                var host = await QueryAsync(key, new { query = "search_ioc", search_term = uri.Host }, "");
                if (host.Found || host.Error) return host;
            }
            return EngineResult.NotFound(Name, "This link is not in ThreatFox.");
        }

        private static async Task<EngineResult> QueryAsync(string key, object body, string notFound)
        {
            if (string.IsNullOrWhiteSpace(key)) return EngineResult.Failed(Name, AbuseChClient.MissingKey);
            try
            {
                using var doc = await AbuseChClient.PostAsync(Endpoint, key, body);
                var root = doc.RootElement;
                string status = AbuseChClient.Status(root);

                if (status == "no_result" || status == "no_results") return EngineResult.NotFound(Name, notFound);
                if (status != "ok") return EngineResult.Failed(Name, $"ThreatFox answered: {status}.");

                var found = new List<string>();
                if (root.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array)
                {
                    foreach (var ioc in data.EnumerateArray())
                    {
                        string malware = AbuseChClient.Str(ioc, "malware_printable");
                        string type = AbuseChClient.Str(ioc, "threat_type");
                        string text = malware.Length > 0 ? malware : "unknown malware";
                        if (type.Length > 0) text += $" ({type.Replace('_', ' ')})";
                        if (!found.Contains(text)) found.Add(text);
                    }
                }
                return found.Count == 0
                    ? EngineResult.NotFound(Name, notFound)
                    : EngineResult.Threat(Name, "Listed in ThreatFox: " + string.Join(", ", found.Take(4)));
            }
            catch (Exception ex)
            {
                return EngineResult.Failed(Name, "ThreatFox could not be queried: " + ex.Message);
            }
        }
    }
}
