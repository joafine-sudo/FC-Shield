# FC Shield Antivirus

A Windows desktop companion security tool built in C# / WPF (.NET 8). It cross-checks
files and URLs against public threat-intelligence feeds and lets you block unwanted
websites on your own PC.

## Design

Dashboard-first layout: a sidebar with vector icons, a status hero with a live
protection ring, stat tiles, a "Protection sources" card and a "Recent activity" feed.
Every page is built from the same card components.

### Themes

Open **Themes** in the sidebar and pick one. The whole app re-colors instantly and the
choice is remembered (`%AppData%\FCShield\theme.txt`).

| Theme   | Look |
|---------|------|
| Dark    | Graphite surfaces with a calm blue accent (default) |
| Light   | Clean and bright, the original FC Shield look |
| Neon    | Deep violet with glowing cyan and magenta highlights |
| Ocean   | Deep sea blues with an aqua accent and mint highlights |
| Sunset  | Warm brown-black with an orange and amber accent |
| Forest  | Dark pine green with a bright green accent and lime highlights |
| Crimson | Dark wine tones with a rose-red accent and violet highlights |

Every theme is a palette in `Services/ThemeManager.cs`. To add a new one: add a value to the
`AppTheme` enum, add a palette (copy one of the existing ones and change the colors) and add
a line to `ThemeManager.Catalog`. The card on the Themes page is created automatically.

## Features

- **File Scanner** — computes a file's SHA-256 hash and checks it against **70+ antivirus engines**
  (VirusTotal, including paid commercial engines) plus **MalwareBazaar**, **YARAify** and **ThreatFox**
  (abuse.ch): about **80 detection sources** in total. The file itself is never uploaded.
- **Clean up** — frees disk space by removing junk you choose: temporary files, Recycle Bin, Windows Update cache, Delivery Optimization files, thumbnails, error reports, memory dumps, DirectX shader cache, Microsoft Store cache, browser cache, Discord/Spotify/Teams cache, and (optional) hiberfil.sys and Windows.old. Shows the free disk space now and after cleaning. Files in use are skipped.
- **Real-time protection** — always on; it cannot be disabled. New files in Downloads are checked automatically.
- **URL Checker** — checks any link against **URLhaus** and **VirusTotal**.
- **WHOIS lookup** — enter a domain or an IP address to see the registrar, when the domain was
  registered / last updated / expires, its name servers and DNSSEC (for IPs: network name, range and
  organization). Newly registered domains (under 30 days) and domains about to expire are flagged.
  You can copy the report or block the website straight from the results. Data comes from RDAP
  (rdap.org), free and without an API key.
- **Website Blocker** — add a domain and it stops resolving on this PC (redirected to
  `127.0.0.1` via the Windows `hosts` file). Remove it any time to restore access.
- **Security Tips** — a short list of practical habits to avoid most attacks.
- **Themes** — Dark, Light, Neon, Ocean, Sunset, Forest and Crimson.
- **Discord / Website / Donate** buttons in the sidebar and About page.

## abuse.ch sources

All abuse.ch platforms use the same key, stored in `apikeys\all-abuse.ch.txt`:

| Source | Used for |
|--------|----------|
| MalwareBazaar | file hashes |
| URLhaus | links |
| YARAify (yaraify.abuse.ch/api) | file hashes: YARA and ClamAV results of abuse.ch |
| ThreatFox | file hashes and links (indicators of compromise) |

MalwareBazaar and URLhaus use `all-abuse.ch.txt` automatically if their own key file is missing.

## WHOIS notes

- WHOIS is done with RDAP, the modern replacement of the old port-43 WHOIS. Some registries hide
  the owner's name for privacy, which is normal. FC Shield shows the registrar and the dates.
- If you enter a subdomain (`blog.example.com`) FC Shield looks up the registered domain
  (`example.com`) for the registration data.

## API keys

The keys are packed **inside the exe** when you build it, so every user gets them automatically
and the app never shows or reads any folder. Put one key per file in the `apikeys` folder of the
project (each file contains only the key) **before building**:

| File               | Service       |
|--------------------|---------------|
| `virustotal.txt`   | VirusTotal    |
| `all-abuse.ch.txt` | MalwareBazaar, URLhaus, YARAify, ThreatFox |
| `malwarebaazar.txt`| MalwareBazaar (optional) |
| `urlhaus.txt`      | URLhaus (optional) |

> **Do not publish the `apikeys` folder or the source code with the keys** (add `apikeys/` to
> `.gitignore`). Keys embedded in an exe are hidden from normal users but can still be extracted by a
> determined person; for real protection, route the requests through your own server.

## How to build & run

1. Install the **.NET 8 SDK** (or newer) and, if you use an IDE, **Visual Studio 2022**
   with the ".NET desktop development" workload.
2. Open a terminal in this folder and run:
   ```
   dotnet build
   dotnet run
   ```
   or open `FCShield.csproj` in Visual Studio and press F5.
3. **Administrator rights are requested automatically.** The Website Blocker edits
   `C:\Windows\System32\drivers\etc\hosts`, which requires admin rights on Windows.
   FC Shield detects on startup whether it's already elevated; if not, it relaunches
   itself and Windows shows the normal UAC prompt. Click **Yes**.

> This project targets `net8.0-windows` (WPF), so it only builds/runs on Windows.

## Limitations (please read)

FC Shield is a **lookup/companion tool**, not a full antivirus engine:
- It does **not** scan your whole system in real time or remove malware. It checks
  a specific file hash or URL against online databases.
- A "not found" result does **not** mean a file/URL is safe. It only means it isn't
  in those particular databases (e.g. very new or targeted malware).
- Keep a full real-time antivirus (e.g. Windows Defender) running alongside it.
- The Website Blocker works per-device via the hosts file; it is not a network-wide
  filter and a technical user could edit the hosts file back manually.
- Because the app runs as Administrator, Windows does not allow dragging files into it
  from a normal Explorer window, so files are picked with the **Browse files** button.

## Project structure

```
FCShield/
├── FCShield.csproj
├── app.manifest
├── App.xaml / App.xaml.cs    # shared styles, icons, entry point (applies saved theme)
├── MainWindow.xaml / .cs     # UI + logic
├── icon/icon.ico             # app / taskbar icon
├── apikeys/                  # keys, embedded in the exe at build time (not shared)
├── Models/
│   └── ScanResult.cs
└── Services/
    ├── ApiKeyStore.cs        # reads the keys embedded in the exe
    ├── ThemeManager.cs       # theme palettes, switches/saves themes
    ├── CleanupService.cs     # Clean up (temp files + Recycle Bin)
    ├── WhoisService.cs       # WHOIS (RDAP)
    ├── AbuseChServices.cs    # YARAify and ThreatFox
    ├── VirusTotalService.cs
    ├── MalwareBazaarService.cs
    ├── UrlhausService.cs
    └── HostsFileService.cs   # website blocker (hosts file)
```

`Services/AppSettings.cs` is no longer used (the API Settings page is gone) and can be deleted.

## Links

- Discord: https://discord.gg/We6xFMA8uY
- Website: https://fc-cloud.vercel.app/
- Donate: https://www.paypal.com/donate/?hosted_button_id=PRUM8MUJVJ284
