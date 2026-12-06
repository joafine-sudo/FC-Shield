# FC Shield Antivirus

A Windows desktop security tool built in C# / WPF (.NET 8). It checks your downloads, files and links
against **70+ antivirus engines** and public threat-intelligence feeds, frees up disk space with a
one-click cleaner, and lets you block unwanted websites on your own PC.

## Highlights

- **70+ antivirus engines** (VirusTotal) plus abuse.ch (MalwareBazaar, YARAify, ThreatFox): about **80 detection sources** in total.
- **Real-time protection** for everything you download from the moment FC Shield is installed.
- **Clean up** that can give you back a lot of disk space (often several GB) in a few clicks.
- **URL Checker**, **WHOIS lookup** and **Website Blocker** in the same app.
- 7 themes, automatic updates and native Windows notifications.

## Features

### Real-time protection (downloads)

FC Shield watches your **Downloads** folder and automatically checks every **new file** that appears
there, to detect whether it is a virus or not. It checks the file's SHA-256 hash against the same
sources as the File Scanner (70+ engines on VirusTotal, MalwareBazaar, YARAify and ThreatFox).
The file itself is never uploaded.

- It is **always on** and cannot be disabled.
- It only checks files that are **downloaded after you install FC Shield**. It does **not** scan the
  files that were already on your PC before (use the **File scanner** to check any of those by hand).
- Files still being downloaded (`.crdownload`, `.part`, `.tmp`...) are checked only when they finish.
- If a file is flagged, Windows shows a **notification** with two buttons: **Keep it** or
  **Remove it**. "Remove it" moves the file to FC Shield's quarantine so it can no longer run.
- Every checked file (clean or not) appears in **Recent activity** on the Dashboard.

### File Scanner

Computes a file's SHA-256 hash and checks it against **70+ antivirus engines** (VirusTotal, including
paid commercial engines) plus **MalwareBazaar**, **YARAify** and **ThreatFox** (abuse.ch): about
**80 detection sources** in total. The file itself is never uploaded. Use it to check any file on
your PC, including the ones that were there before installing FC Shield.

### Clean up

Frees disk space by removing junk that Windows and common apps leave behind. It first **scans** and
shows how much space each item uses, then you choose what to remove. It shows the free space on your
system drive **now and after cleaning**, and on many PCs it recovers a really good amount of space
(several GB, and tens of GB if you also remove Windows.old).

| Item | Ticked by default |
|------|:-:|
| Temporary files (your Temp folder and `C:\Windows\Temp`; files changed in the last hour are kept) | Yes |
| Recycle Bin | Yes |
| Windows Update cleanup (already-applied update downloads) | Yes |
| Delivery Optimization files | Yes |
| Thumbnails cache | Yes |
| Windows error reports | Yes |
| Memory dumps (`MEMORY.DMP`, Minidump, crash dumps) | Yes |
| DirectX / NVIDIA / AMD shader cache | Yes |
| Microsoft Store cache | Yes |
| Browser cache (Chrome, Edge, Brave, Vivaldi, Firefox) | Yes |
| App cache (Discord, Spotify, Teams) | Yes |
| Hibernation file `hiberfil.sys` (turns off hibernation and Fast Startup) | No, optional |
| Previous Windows installation `Windows.old` (often 10-30 GB; you can no longer go back to the old Windows version) | No, optional |

Safe by design: only cache and junk locations are touched. **Documents, passwords, cookies, browser
history and app settings are never deleted.** Files in use by running programs are skipped (close
your browsers and apps first for best results). The two optional items show an extra warning before
anything is removed.

### URL Checker

Checks any link against **URLhaus** and **VirusTotal**.

### WHOIS lookup

Enter a domain or an IP address to see the registrar, when the domain was registered / last updated /
expires, its name servers and DNSSEC (for IPs: network name, range and organization). Newly
registered domains (under 30 days) and domains about to expire are flagged. You can copy the report
or block the website straight from the results. Data comes from RDAP (rdap.org), free and without
an API key.

### Website Blocker

Add a domain and it stops resolving on this PC (redirected to `127.0.0.1` via the Windows `hosts`
file). Remove it any time to restore access.

### Security Tips, Themes and updates

- **Security Tips**: a short list of practical habits to avoid most attacks.
- **Themes**: Dark, Light, Neon, Ocean, Sunset, Forest and Crimson.
- **Automatic updates**: FC Shield checks GitHub for a newer version and can update itself.
- **Discord / Website / Donate** buttons in the sidebar and About page.

## Design

Dashboard-first layout: a sidebar with vector icons, a status hero with a live protection ring,
stat tiles, a "Protection sources" card and a "Recent activity" feed. Every page is built from the
same card components.

### Themes

Open **Themes** in the sidebar and pick one. The whole app re-colors instantly and the choice is
remembered (`%AppData%\FCShield\theme.txt`).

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
`AppTheme` enum, add a palette (copy one of the existing ones and change the colors) and add a line
to `ThemeManager.Catalog`. The card on the Themes page is created automatically.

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

- WHOIS is done with RDAP, the modern replacement of the old port-43 WHOIS. Some registries hide the
  owner's name for privacy, which is normal. FC Shield shows the registrar and the dates.
- If you enter a subdomain (`blog.example.com`) FC Shield looks up the registered domain
  (`example.com`) for the registration data.

## API keys

The keys are packed **inside the exe** when you build it, so every user gets them automatically and
the app never shows or reads any folder. Put one key per file in the `apikeys` folder of the project
(each file contains only the key) **before building**:

| File               | Service       |
|--------------------|---------------|
| `virustotal.txt`   | VirusTotal    |
| `all-abuse.ch.txt` | MalwareBazaar, URLhaus, YARAify, ThreatFox |
| `malwarebaazar.txt`| MalwareBazaar (optional) |
| `urlhaus.txt`      | URLhaus (optional) |

> **Do not publish the `apikeys` folder or the source code with the keys** (add `apikeys/` to
> `.gitignore`). Keys embedded in an exe are hidden from normal users but can still be extracted by
> a determined person; for real protection, route the requests through your own server.

## How to build & run

1. Install the **.NET 8 SDK** (or newer) and, if you use an IDE, **Visual Studio 2022** with the
   ".NET desktop development" workload.
2. Open a terminal in this folder and run:
   ```
   dotnet build
   dotnet run
   ```
   or open `FCShield.csproj` in Visual Studio and press F5.
3. **Administrator rights are requested automatically.** The Website Blocker edits
   `C:\Windows\System32\drivers\etc\hosts`, which requires admin rights on Windows. FC Shield detects
   on startup whether it's already elevated; if not, it relaunches itself and Windows shows the
   normal UAC prompt. Click **Yes**.

> This project targets `net8.0-windows10.0.19041.0` (WPF), so it only builds/runs on Windows 10
> (version 2004) or newer. The Windows SDK version is needed for the native notifications with buttons.

## Limitations (please read)

FC Shield is a **lookup/companion tool**, not a full antivirus engine:

- Real-time protection only checks **new files that appear in your Downloads folder after FC Shield
  was installed**. It does **not** scan the files already on your PC and it does not scan the whole
  system. To check an older file, use the **File scanner**.
- It checks a file's hash against online databases; it does not analyze the file's behavior.
- A "not found" result does **not** mean a file/URL is safe. It only means it isn't in those
  particular databases (e.g. very new or targeted malware).
- Keep a full real-time antivirus (e.g. Windows Defender) running alongside it.
- The Website Blocker works per-device via the hosts file; it is not a network-wide filter and a
  technical user could edit the hosts file back manually.
- Because the app runs as Administrator, Windows does not allow dragging files into it from a
  normal Explorer window, so files are picked with the **Browse files** button.

## Files FC Shield saves on your PC

Everything is stored in `%AppData%\FCShield\`:

| File / folder | Purpose |
|---------------|---------|
| `theme.txt` | Selected theme |
| `realtime.json` | Folders watched by real-time protection |
| `Quarantine\` | Files removed after a threat notification (renamed to `.quarantined`) |
| `update.json` | Last installed version (for updates) |
| `crash.log` | Error details if the app fails to start |

## Project structure

```
FCShield/
├── FCShield.csproj
├── app.manifest
├── App.xaml / App.xaml.cs    # shared styles, icons, entry point (admin elevation, applies saved theme)
├── MainWindow.xaml / .cs     # UI + logic
├── icon/icon.ico             # app / taskbar icon
├── apikeys/                  # keys, embedded in the exe at build time (not shared)
├── Models/
│   └── ScanResult.cs
└── Services/
    ├── ApiKeyStore.cs                 # reads the keys embedded in the exe
    ├── ThemeManager.cs                # theme palettes, switches/saves themes
    ├── RealtimeProtectionService.cs   # watches Downloads, checks new files, quarantine
    ├── ToastNotifier.cs               # Windows notification with "Keep it" / "Remove it"
    ├── UpdateService.cs               # checks GitHub for a newer FCShield.exe and updates
    ├── CleanupService.cs              # Clean up (junk files, caches, Recycle Bin...)
    ├── WhoisService.cs                # WHOIS (RDAP)
    ├── AbuseChServices.cs             # YARAify and ThreatFox
    ├── VirusTotalService.cs
    ├── MalwareBazaarService.cs
    ├── UrlhausService.cs
    └── HostsFileService.cs            # website blocker (hosts file)
```

`Services/AppSettings.cs` is no longer used (the API Settings page is gone) and can be deleted.

## Links

- Discord: https://discord.gg/We6xFMA8uY
- Website: https://fc-cloud.vercel.app/
- Donate: https://www.paypal.com/donate/?hosted_button_id=PRUM8MUJVJ284
