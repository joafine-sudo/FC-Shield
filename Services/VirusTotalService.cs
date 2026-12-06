using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using FCShield.Models;

namespace FCShield.Services
{
    /// <summary>
    /// Thin wrapper around the public VirusTotal API v3.
    /// Docs: https://docs.virustotal.com/reference/overview
    /// Requires the user's own API key (free tier works, but is rate limited).
    /// </summary>
    public class VirusTotalService
    {
        private readonly HttpClient _http;

        public VirusTotalService()
        {
            _http = new HttpClient { BaseAddress = new Uri("https://www.virustotal.com/api/v3/") };
        }

        /// <summary>Looks up a file by its SHA-256 hash.</summary>
        public async Task<ScanResult> CheckFileHashAsync(string sha256, string apiKey)
        {
            var result = new ScanResult { SourceName = "VirusTotal" };

            if (string.IsNullOrWhiteSpace(apiKey))
            {
                result.Error = true;
                result.ErrorMessage = "No VirusTotal API key configured (see API Settings tab).";
                return result;
            }

            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, $"files/{sha256}");
                request.Headers.Add("x-apikey", apiKey);

                using var response = await _http.SendAsync(request);

                if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
                {
                    result.Found = false;
                    result.Summary = "Not found in VirusTotal's database (does not mean it is safe).";
                    return result;
                }

                response.EnsureSuccessStatusCode();
                var body = await response.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(body);

                var attrs = doc.RootElement.GetProperty("data").GetProperty("attributes");
                var stats = attrs.GetProperty("last_analysis_stats");

                int malicious = stats.GetProperty("malicious").GetInt32();
                int suspicious = stats.TryGetProperty("suspicious", out var s) ? s.GetInt32() : 0;
                int total = 0;
                foreach (var prop in stats.EnumerateObject()) total += prop.Value.GetInt32();

                result.Found = true;
                result.Positives = malicious + suspicious;
                result.TotalEngines = total;
                result.IsMalicious = result.Positives > 0;
                result.Summary = result.IsMalicious
                    ? $"{result.Positives}/{total} security engines flagged this file as malicious."
                    : $"Clean: 0/{total} engines flagged this file.";
                result.RawInfo = attrs.TryGetProperty("meaningful_name", out var name) ? name.GetString() ?? "" : "";
            }
            catch (Exception ex)
            {
                result.Error = true;
                result.ErrorMessage = $"VirusTotal request failed: {ex.Message}";
            }

            return result;
        }

        /// <summary>Submits a URL for analysis and retrieves its report.</summary>
        public async Task<ScanResult> CheckUrlAsync(string url, string apiKey)
        {
            var result = new ScanResult { SourceName = "VirusTotal" };

            if (string.IsNullOrWhiteSpace(apiKey))
            {
                result.Error = true;
                result.ErrorMessage = "No VirusTotal API key configured (see API Settings tab).";
                return result;
            }

            try
            {
                // VirusTotal identifies URLs by a URL-safe base64 of the URL, no padding.
                string urlId = Convert.ToBase64String(Encoding.UTF8.GetBytes(url))
                    .Replace("+", "-").Replace("/", "_").TrimEnd('=');

                using var getReq = new HttpRequestMessage(HttpMethod.Get, $"urls/{urlId}");
                getReq.Headers.Add("x-apikey", apiKey);
                using var getResp = await _http.SendAsync(getReq);

                if (getResp.StatusCode == System.Net.HttpStatusCode.NotFound)
                {
                    // Not analyzed yet -> submit it, then poll once for the quick result.
                    using var postReq = new HttpRequestMessage(HttpMethod.Post, "urls");
                    postReq.Headers.Add("x-apikey", apiKey);
                    postReq.Content = new FormUrlEncodedContent(new[]
                    {
                        new System.Collections.Generic.KeyValuePair<string, string>("url", url)
                    });
                    using var postResp = await _http.SendAsync(postReq);
                    postResp.EnsureSuccessStatusCode();

                    result.Found = false;
                    result.Summary = "URL submitted to VirusTotal for first-time analysis. Try again in ~60 seconds for a verdict.";
                    return result;
                }

                getResp.EnsureSuccessStatusCode();
                var body = await getResp.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(body);

                var attrs = doc.RootElement.GetProperty("data").GetProperty("attributes");
                var stats = attrs.GetProperty("last_analysis_stats");

                int malicious = stats.GetProperty("malicious").GetInt32();
                int suspicious = stats.TryGetProperty("suspicious", out var s) ? s.GetInt32() : 0;
                int total = 0;
                foreach (var prop in stats.EnumerateObject()) total += prop.Value.GetInt32();

                result.Found = true;
                result.Positives = malicious + suspicious;
                result.TotalEngines = total;
                result.IsMalicious = result.Positives > 0;
                result.Summary = result.IsMalicious
                    ? $"{result.Positives}/{total} security engines flagged this URL as malicious/suspicious."
                    : $"Clean: 0/{total} engines flagged this URL.";
            }
            catch (Exception ex)
            {
                result.Error = true;
                result.ErrorMessage = $"VirusTotal request failed: {ex.Message}";
            }

            return result;
        }
    }
}
