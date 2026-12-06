using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace FCShield.Services
{
    /// <summary>
    /// Blocks websites the way parental-control and enterprise security tools do:
    /// by redirecting the domain to 127.0.0.1 inside the Windows hosts file
    /// (C:\Windows\System32\drivers\etc\hosts). Once a domain is redirected there,
    /// the browser tries to reach it at 127.0.0.1 instead of the real server and
    /// the site fails to load / shows a connection error - exactly the behavior
    /// requested ("add wikipedia.org to the blocker -> it stops opening").
    ///
    /// Every line FC Shield adds is tagged with a "# FCShield-BLOCK" marker comment,
    /// so the app can tell its own entries apart from the user's pre-existing ones
    /// and never touches anything it didn't add itself.
    /// </summary>
    public class HostsFileService
    {
        private static readonly string HostsPath =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");

        private const string MarkerPrefix = "# FCShield-BLOCK:";

        /// <summary>Returns the list of domains currently blocked by FC Shield.</summary>
        public List<string> GetBlockedDomains()
        {
            var domains = new List<string>();
            if (!File.Exists(HostsPath)) return domains;

            foreach (var line in File.ReadAllLines(HostsPath))
            {
                var trimmed = line.Trim();
                if (trimmed.StartsWith(MarkerPrefix))
                {
                    var domain = trimmed.Substring(MarkerPrefix.Length).Trim();
                    if (!string.IsNullOrWhiteSpace(domain) && !domains.Contains(domain))
                        domains.Add(domain);
                }
            }
            return domains;
        }

        /// <summary>
        /// Blocks a domain (and its "www." variant) by pointing it at 127.0.0.1.
        /// Throws UnauthorizedAccessException if the app isn't running as Administrator.
        /// </summary>
        public void BlockDomain(string rawDomain)
        {
            string domain = NormalizeDomain(rawDomain);
            if (string.IsNullOrWhiteSpace(domain))
                throw new ArgumentException("Invalid domain/website.");

            if (GetBlockedDomains().Contains(domain))
                return; // already blocked, nothing to do

            var lines = new List<string>
            {
                $"{MarkerPrefix} {domain}",
                $"127.0.0.1\t{domain}",
                $"127.0.0.1\twww.{domain}"
            };

            EnsureHostsWritable();
            File.AppendAllLines(HostsPath, new[] { "" }.Concat(lines));
            FlushDnsCache();
        }

        /// <summary>Removes a previously blocked domain, restoring normal access.</summary>
        public void UnblockDomain(string rawDomain)
        {
            string domain = NormalizeDomain(rawDomain);
            if (!File.Exists(HostsPath)) return;

            var original = File.ReadAllLines(HostsPath).ToList();
            var result = new List<string>();
            bool skipNextTwo = false;

            foreach (var line in original)
            {
                var trimmed = line.Trim();

                if (trimmed == $"{MarkerPrefix} {domain}")
                {
                    skipNextTwo = true; // also drop the two "127.0.0.1 ..." lines that follow
                    continue;
                }

                if (skipNextTwo)
                {
                    if (trimmed.StartsWith("127.0.0.1") &&
                        (trimmed.Contains(domain) || trimmed.Contains($"www.{domain}")))
                    {
                        continue;
                    }
                    skipNextTwo = false;
                }

                result.Add(line);
            }

            EnsureHostsWritable();
            File.WriteAllLines(HostsPath, result);
            FlushDnsCache();
        }

        /// <summary>Strips protocol, path, port and trailing slash so users can paste a full URL.</summary>
        private string NormalizeDomain(string input)
        {
            input = input.Trim();
            input = Regex.Replace(input, @"^https?://", "", RegexOptions.IgnoreCase);
            input = input.Split('/')[0];
            input = input.Split(':')[0];
            if (input.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
                input = input.Substring(4);
            return input.ToLowerInvariant();
        }

        private void EnsureHostsWritable()
        {
            if (!File.Exists(HostsPath))
                throw new FileNotFoundException("Windows hosts file not found: " + HostsPath);

            var attributes = File.GetAttributes(HostsPath);
            if ((attributes & FileAttributes.ReadOnly) == FileAttributes.ReadOnly)
                File.SetAttributes(HostsPath, attributes & ~FileAttributes.ReadOnly);
        }

        /// <summary>Flushes the Windows DNS resolver cache so the block takes effect immediately.</summary>
        private void FlushDnsCache()
        {
            try
            {
                var psi = new ProcessStartInfo("ipconfig", "/flushdns")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using var proc = Process.Start(psi);
                proc?.WaitForExit(3000);
            }
            catch
            {
                // Non-fatal: the block still works, it just might take a bit longer
                // for the OS's DNS cache to expire naturally.
            }
        }
    }
}
