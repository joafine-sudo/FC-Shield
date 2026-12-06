using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FCShield.Services
{
    /// <summary>Where an IP address is hosted.</summary>
    public sealed class IpLocation
    {
        public string Ip { get; set; } = "";
        public string Country { get; set; } = "";
        public string CountryCode { get; set; } = "";
        public string Region { get; set; } = "";
        public string City { get; set; } = "";
        public string Isp { get; set; } = "";
        public string Org { get; set; } = "";
        public string Asn { get; set; } = "";
        public string Timezone { get; set; } = "";
        public double? Latitude { get; set; }
        public double? Longitude { get; set; }
        public string? Error { get; set; }
    }

    /// <summary>Everything the WHOIS page shows for a domain or an IP address.</summary>
    public sealed class WhoisInfo
    {
        public string Query { get; set; } = "";
        public string Target { get; set; } = "";
        public bool IsIp { get; set; }
        public string? Error { get; set; }

        // Domain registration
        public string? RegisteredDomain { get; set; }
        public string? Registrar { get; set; }
        public string? Dnssec { get; set; }
        public DateTimeOffset? Registered { get; set; }
        public DateTimeOffset? Updated { get; set; }
        public DateTimeOffset? Expires { get; set; }
        public List<string> Status { get; } = new();
        public List<string> NameServers { get; } = new();

        // IP network registration
        public string? NetName { get; set; }
        public string? NetRange { get; set; }
        public string? NetType { get; set; }
        public string? NetCountry { get; set; }
        public string? NetOrg { get; set; }

        public List<IpLocation> Locations { get; } = new();
        public List<string> Notes { get; } = new();
    }

    /// <summary>
    /// WHOIS data through RDAP (the modern WHOIS, JSON over HTTPS, no key needed) via rdap.org,
    /// DNS resolution with the system resolver, and IP geolocation through ipwho.is (free, no key).
    /// </summary>
    public sealed class WhoisService
    {
        private static readonly HttpClient Http = CreateClient();

        private static HttpClient CreateClient()
        {
            var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = true, MaxAutomaticRedirections = 5 })
            {
                Timeout = TimeSpan.FromSeconds(15)
            };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("FCShield/1.0");
            client.DefaultRequestHeaders.Accept.ParseAdd("application/rdap+json");
            client.DefaultRequestHeaders.Accept.ParseAdd("application/json");
            return client;
        }

        public async Task<WhoisInfo> LookupAsync(string input)
        {
            var info = new WhoisInfo { Query = input.Trim() };

            string? host = ExtractHost(input);
            if (host == null)
            {
                info.Error = "Enter a domain name or an IP address, for example example.com or 8.8.8.8.";
                return info;
            }
            info.Target = host;

            // ---- IP address ----
            if (IPAddress.TryParse(host, out var ip))
            {
                info.IsIp = true;
                var rdapTask = LoadIpRdapAsync(info, ip.ToString());
                var locTask = LocateAsync(ip.ToString());
                await Task.WhenAll(rdapTask, locTask);
                info.Locations.Add(locTask.Result);
                if (!rdapTask.Result)
                    info.Notes.Add("Registration data for this address could not be retrieved.");
                return info;
            }

            // ---- Domain name ----
            var resolveTask = ResolveAsync(host);
            bool rdapOk = await LoadDomainRdapAsync(info, host);
            var ips = await resolveTask;

            var locations = await Task.WhenAll(ips.Select(LocateAsync));
            info.Locations.AddRange(locations);

            if (!rdapOk)
                info.Notes.Add("WHOIS data is not available for this domain (its registry may not support RDAP, or the name is not registered).");
            if (ips.Count == 0)
                info.Notes.Add("This name does not resolve to an IP address (no DNS A/AAAA record found).");

            if (!rdapOk && ips.Count == 0)
                info.Error = $"Nothing was found for \"{host}\". Check the spelling of the domain.";

            return info;
        }

        // ============================= helpers =============================

        private static string? ExtractHost(string input)
        {
            string s = input.Trim();
            if (s.Length == 0) return null;
            if (!s.Contains("://")) s = "http://" + s;
            if (!Uri.TryCreate(s, UriKind.Absolute, out var uri)) return null;
            string host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
            return host.Length == 0 ? null : host;
        }

        private static async Task<List<string>> ResolveAsync(string host)
        {
            try
            {
                var addresses = await Dns.GetHostAddressesAsync(host);
                return addresses
                    .OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
                    .Select(a => a.ToString())
                    .Distinct()
                    .Take(4)
                    .ToList();
            }
            catch
            {
                return new List<string>();
            }
        }

        private static async Task<JsonDocument?> GetJsonAsync(string url)
        {
            try
            {
                using var response = await Http.GetAsync(url);
                if (!response.IsSuccessStatusCode) return null;
                string body = await response.Content.ReadAsStringAsync();
                return JsonDocument.Parse(body);
            }
            catch
            {
                return null;
            }
        }

        private static string Str(JsonElement e, string name) =>
            e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
                ? v.GetString() ?? ""
                : "";

        private static DateTimeOffset? ParseDate(string s) =>
            DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null;

        /// <summary>Reads the "fn" (formatted name) of an RDAP entity from its vCard.</summary>
        private static string? EntityName(JsonElement entity)
        {
            if (!entity.TryGetProperty("vcardArray", out var vcard) || vcard.ValueKind != JsonValueKind.Array || vcard.GetArrayLength() < 2)
                return null;
            var items = vcard[1];
            if (items.ValueKind != JsonValueKind.Array) return null;
            foreach (var item in items.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Array && item.GetArrayLength() >= 4 &&
                    item[0].ValueKind == JsonValueKind.String && item[0].GetString() == "fn" &&
                    item[3].ValueKind == JsonValueKind.String)
                    return item[3].GetString();
            }
            return null;
        }

        private static bool HasRole(JsonElement entity, string role)
        {
            if (!entity.TryGetProperty("roles", out var roles) || roles.ValueKind != JsonValueKind.Array) return false;
            return roles.EnumerateArray().Any(r => r.ValueKind == JsonValueKind.String &&
                                                   string.Equals(r.GetString(), role, StringComparison.OrdinalIgnoreCase));
        }

        private static void ReadEvents(JsonElement root, WhoisInfo info)
        {
            if (!root.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Array) return;
            foreach (var ev in events.EnumerateArray())
            {
                var date = ParseDate(Str(ev, "eventDate"));
                switch (Str(ev, "eventAction").ToLowerInvariant())
                {
                    case "registration": info.Registered = date; break;
                    case "last changed": info.Updated = date; break;
                    case "expiration": info.Expires = date; break;
                }
            }
        }

        // ============================= domain registration =============================
        // 1) RDAP at the registry of the TLD (found through the official IANA list), 2) rdap.org,
        // 3) classic WHOIS on port 43. Some TLDs (like .pt) are not covered by every method.

        private static Dictionary<string, string>? _rdapServers;

        /// <summary>Downloads the IANA list that says which RDAP server handles each TLD (once per run).</summary>
        private static async Task<Dictionary<string, string>> GetRdapServersAsync()
        {
            if (_rdapServers != null) return _rdapServers;
            var map = new Dictionary<string, string>();
            using var doc = await GetJsonAsync("https://data.iana.org/rdap/dns.json");
            if (doc != null && doc.RootElement.TryGetProperty("services", out var services) && services.ValueKind == JsonValueKind.Array)
            {
                foreach (var service in services.EnumerateArray())
                {
                    if (service.ValueKind != JsonValueKind.Array || service.GetArrayLength() < 2) continue;
                    string? url = service[1].EnumerateArray().Select(u => u.GetString()).FirstOrDefault(u => !string.IsNullOrEmpty(u));
                    if (url == null) continue;
                    foreach (var tld in service[0].EnumerateArray())
                        if (tld.GetString() is string t) map[t.ToLowerInvariant()] = url.EndsWith('/') ? url : url + "/";
                }
            }
            if (map.Count > 0) _rdapServers = map;
            return map;
        }

        private static async Task<bool> LoadDomainRdapAsync(WhoisInfo info, string host)
        {
            // WHOIS only knows the registered domain. If "blog.example.com" is not found, try "example.com".
            var labels = host.Split('.');
            string tld = labels[^1];
            var servers = await GetRdapServersAsync();

            for (int i = 0; i <= labels.Length - 2; i++)
            {
                string candidate = string.Join('.', labels.Skip(i));
                string escaped = Uri.EscapeDataString(candidate);

                var urls = new List<string>();
                if (servers.TryGetValue(tld, out var baseUrl)) urls.Add(baseUrl + "domain/" + escaped);
                urls.Add("https://rdap.org/domain/" + escaped);

                foreach (var url in urls)
                {
                    using var doc = await GetJsonAsync(url);
                    if (doc == null) continue;
                    ReadDomainRdap(info, doc.RootElement, candidate);
                    return true;
                }
            }

            // RDAP failed: try the classic WHOIS protocol.
            for (int i = 0; i <= labels.Length - 2; i++)
            {
                string candidate = string.Join('.', labels.Skip(i));
                if (await LoadDomainRawWhoisAsync(info, candidate, tld)) return true;
            }
            return false;
        }

        private static void ReadDomainRdap(WhoisInfo info, JsonElement root, string candidate)
        {
            info.RegisteredDomain = candidate;
            ReadEvents(root, info);

            if (root.TryGetProperty("status", out var status) && status.ValueKind == JsonValueKind.Array)
                info.Status.AddRange(status.EnumerateArray().Where(s => s.ValueKind == JsonValueKind.String).Select(s => s.GetString()!));

            if (root.TryGetProperty("nameservers", out var ns) && ns.ValueKind == JsonValueKind.Array)
                info.NameServers.AddRange(ns.EnumerateArray()
                    .Select(n => Str(n, "ldhName").ToLowerInvariant())
                    .Where(n => n.Length > 0));

            if (root.TryGetProperty("entities", out var entities) && entities.ValueKind == JsonValueKind.Array)
            {
                foreach (var entity in entities.EnumerateArray())
                {
                    if (HasRole(entity, "registrar")) { info.Registrar = EntityName(entity); break; }
                }
            }

            if (root.TryGetProperty("secureDNS", out var sec) && sec.ValueKind == JsonValueKind.Object &&
                sec.TryGetProperty("delegationSigned", out var signed) &&
                (signed.ValueKind == JsonValueKind.True || signed.ValueKind == JsonValueKind.False))
                info.Dnssec = signed.GetBoolean() ? "Signed" : "Not signed";
        }

        // ---------- classic WHOIS (port 43) ----------

        private static async Task<string?> RawWhoisAsync(string server, string query)
        {
            try
            {
                using var client = new System.Net.Sockets.TcpClient();
                var connect = client.ConnectAsync(server, 43);
                if (await Task.WhenAny(connect, Task.Delay(8000)) != connect) return null;
                await connect;

                using var cts = new CancellationTokenSource(10000);
                using var stream = client.GetStream();
                await stream.WriteAsync(Encoding.UTF8.GetBytes(query + "\r\n"), cts.Token);
                using var ms = new MemoryStream();
                await stream.CopyToAsync(ms, 81920, cts.Token);
                return Encoding.UTF8.GetString(ms.ToArray());
            }
            catch
            {
                return null;
            }
        }

        private static readonly string[] DateFormats =
        {
            "dd/MM/yyyy HH:mm:ss", "dd/MM/yyyy", "yyyy.MM.dd", "yyyy.MM.dd HH:mm:ss", "dd-MMM-yyyy", "dd-MMM-yyyy HH:mm:ss",
            "yyyy-MM-dd", "yyyy-MM-dd HH:mm:ss", "yyyy/MM/dd", "dd.MM.yyyy", "MM/dd/yyyy"
        };

        private static DateTimeOffset? ParseLooseDate(string s)
        {
            s = s.Trim();
            if (s.Length == 0) return null;
            var direct = ParseDate(s);
            if (direct != null) return direct;
            return DateTimeOffset.TryParseExact(s, DateFormats, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var d) ? d : null;
        }

        private static async Task<bool> LoadDomainRawWhoisAsync(WhoisInfo info, string domain, string tld)
        {
            // Ask IANA which WHOIS server handles this TLD.
            string? iana = await RawWhoisAsync("whois.iana.org", tld);
            string? server = iana?.Split('\n')
                .Select(l => l.Trim())
                .Where(l => l.StartsWith("whois:", StringComparison.OrdinalIgnoreCase))
                .Select(l => l.Substring(6).Trim())
                .FirstOrDefault(l => l.Length > 0);
            if (server == null) return false;

            string? text = await RawWhoisAsync(server, domain);
            if (string.IsNullOrWhiteSpace(text)) return false;

            DateTimeOffset? created = null, updated = null, expires = null;
            string? registrar = null;
            var status = new List<string>();
            var nameServers = new List<string>();

            foreach (var raw in text.Split('\n'))
            {
                string line = raw.Trim();
                int colon = line.IndexOf(':');
                if (colon <= 0 || line.StartsWith('%') || line.StartsWith('#') || line.StartsWith(">>>")) continue;

                string key = line.Substring(0, colon).Trim().ToLowerInvariant();
                string value = line.Substring(colon + 1).Trim();
                if (value.Length == 0) continue;

                switch (key)
                {
                    case "creation date": case "created": case "registered": case "registration date":
                    case "domain registered": case "created on": case "registered on":
                        created ??= ParseLooseDate(value); break;
                    case "updated date": case "last updated": case "last modified": case "changed": case "last update":
                        updated ??= ParseLooseDate(value); break;
                    case "expiry date": case "expiration date": case "registry expiry date": case "expires":
                    case "paid-till": case "expire date": case "expires on":
                        expires ??= ParseLooseDate(value); break;
                    case "registrar": case "sponsoring registrar": case "registrar name":
                        registrar ??= value; break;
                    case "status": case "domain status":
                        status.Add(value.Split(' ')[0]); break;
                    case "name server": case "nserver": case "nameserver":
                        nameServers.Add(value.Split(' ')[0].TrimEnd('.').ToLowerInvariant()); break;
                }
            }

            if (created == null && updated == null && expires == null && registrar == null && nameServers.Count == 0)
                return false;

            info.RegisteredDomain = domain;
            info.Registered = created;
            info.Updated = updated;
            info.Expires = expires;
            info.Registrar = registrar;
            info.Status.AddRange(status.Distinct());
            info.NameServers.AddRange(nameServers.Distinct());
            return true;
        }

        // ============================= RDAP: IP network =============================

        private static async Task<bool> LoadIpRdapAsync(WhoisInfo info, string ip)
        {
            using var doc = await GetJsonAsync("https://rdap.org/ip/" + Uri.EscapeDataString(ip));
            if (doc == null) return false;

            var root = doc.RootElement;
            info.NetName = Str(root, "name");
            info.NetType = Str(root, "type");
            info.NetCountry = Str(root, "country");

            string start = Str(root, "startAddress"), end = Str(root, "endAddress");
            if (start.Length > 0 && end.Length > 0) info.NetRange = $"{start} - {end}";

            ReadEvents(root, info);

            if (root.TryGetProperty("entities", out var entities) && entities.ValueKind == JsonValueKind.Array)
            {
                foreach (var entity in entities.EnumerateArray())
                {
                    string? name = EntityName(entity);
                    if (name == null) continue;
                    info.NetOrg ??= name;
                    if (HasRole(entity, "registrant")) { info.NetOrg = name; break; }
                }
            }
            return true;
        }

        // ============================= IP location =============================

        private static async Task<IpLocation> LocateAsync(string ip)
        {
            var loc = new IpLocation { Ip = ip };
            using var doc = await GetJsonAsync("https://ipwho.is/" + Uri.EscapeDataString(ip));
            if (doc == null)
            {
                loc.Error = "The location service could not be reached.";
                return loc;
            }

            var root = doc.RootElement;
            if (root.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.False)
            {
                string message = Str(root, "message");
                loc.Error = message.Length > 0 ? message : "No location data for this address.";
                return loc;
            }

            loc.Country = Str(root, "country");
            loc.CountryCode = Str(root, "country_code");
            loc.Region = Str(root, "region");
            loc.City = Str(root, "city");
            if (root.TryGetProperty("latitude", out var lat) && lat.ValueKind == JsonValueKind.Number) loc.Latitude = lat.GetDouble();
            if (root.TryGetProperty("longitude", out var lon) && lon.ValueKind == JsonValueKind.Number) loc.Longitude = lon.GetDouble();

            if (root.TryGetProperty("connection", out var conn) && conn.ValueKind == JsonValueKind.Object)
            {
                loc.Isp = Str(conn, "isp");
                loc.Org = Str(conn, "org");
                if (conn.TryGetProperty("asn", out var asn) && asn.ValueKind == JsonValueKind.Number)
                    loc.Asn = "AS" + asn.GetInt64();
            }
            if (root.TryGetProperty("timezone", out var tz) && tz.ValueKind == JsonValueKind.Object)
                loc.Timezone = Str(tz, "id");

            return loc;
        }
    }
}
