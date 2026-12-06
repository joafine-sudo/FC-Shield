using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using FCShield.Models;

namespace FCShield.Services
{
    /// <summary>
    /// Client for abuse.ch URLhaus API (lookup of known malicious/malware-distribution URLs).
    /// Docs: https://urlhaus-api.abuse.ch/
    /// Requires an Auth-Key header with the user's own free abuse.ch account key.
    /// </summary>
    public class UrlhausService
    {
        private readonly HttpClient _http;
        private const string Endpoint = "https://urlhaus-api.abuse.ch/v1/url/";

        public UrlhausService()
        {
            _http = new HttpClient();
        }

        public async Task<ScanResult> CheckUrlAsync(string url, string authKey)
        {
            var result = new ScanResult { SourceName = "URLhaus" };

            if (string.IsNullOrWhiteSpace(authKey))
            {
                result.Error = true;
                result.ErrorMessage = "No URLhaus Auth-Key configured (see API Settings tab).";
                return result;
            }

            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint);
                request.Headers.Add("Auth-Key", authKey);
                request.Content = new FormUrlEncodedContent(new[]
                {
                    new KeyValuePair<string, string>("url", url)
                });

                using var response = await _http.SendAsync(request);
                response.EnsureSuccessStatusCode();
                var body = await response.Content.ReadAsStringAsync();
                using var doc = JsonDocument.Parse(body);

                string queryStatus = doc.RootElement.GetProperty("query_status").GetString() ?? "";

                if (queryStatus == "no_results")
                {
                    result.Found = false;
                    result.Summary = "URL not found in URLhaus's malicious-URL database.";
                    return result;
                }

                if (queryStatus != "ok")
                {
                    result.Error = true;
                    result.ErrorMessage = $"URLhaus returned status: {queryStatus}";
                    return result;
                }

                string threat = doc.RootElement.TryGetProperty("threat", out var th) ? th.GetString() ?? "malware_download" : "malware_download";
                string status = doc.RootElement.TryGetProperty("url_status", out var st) ? st.GetString() ?? "unknown" : "unknown";

                result.Found = true;
                result.IsMalicious = true;
                result.Positives = 1;
                result.TotalEngines = 1;
                result.Summary = $"Listed in URLhaus as a known threat ({threat}). Status: {status}.";
                result.RawInfo = threat;
            }
            catch (Exception ex)
            {
                result.Error = true;
                result.ErrorMessage = $"URLhaus request failed: {ex.Message}";
            }

            return result;
        }
    }
}
