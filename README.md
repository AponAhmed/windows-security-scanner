# Security Scanner and Fixer

Scans this Windows PC for security problems in a terminal window, then lets you choose what to fix.

- Scanning only reads settings.
- A fix is made only after you choose it **and** answer Y.
- Each fix is saved in a log together with the command that undoes it.

## Screenshots

These images show the tool's screens with example data, not a real PC.

**Menu**

![Menu with deep scan, quick scan, scan only, app updates and reports](screenshots/menu.png)

**Scan results** (shortened)

![Scan results marked PASS, WARN, FAIL and INFO, with a suggested fix under each problem](screenshots/scan.png)

**Choosing fixes**

![List of fixes, with a yes or no question and an undo command for each one](screenshots/fix.png)

## How to run

1. Double-click `Run-Audit.bat`.
2. Choose **Yes** when Windows asks for permission.
3. Choose from the menu:

| Choice | What it does |
|---|---|
| 1 | Deep scan, then choose fixes (recommended, 2 to 4 minutes) |
| 2 | Quick scan, then choose fixes (about 40 seconds) |
| 3 | Deep scan only, change nothing |
| 4 | List app updates (uses the internet, installs nothing) |
| 5 | Open this folder |
| Q | Quit |

Keep all the files in this folder together. You can move the whole folder anywhere.

## Fixing problems

After a scan you see a numbered list of the fixes the tool can make.

- Type numbers such as `1,3`, or `A` to go through all of them. Press Enter for none.
- For each one you see what happens and how to undo it. Then answer `Y` (yes), `N` (no) or `Q` (stop).
- Afterwards the tool checks whether the fix worked.

To undo a fix, open `Fix-Log-<date>-<time>.txt`, copy its Undo command and run it in Terminal (Admin).

Some problems must be fixed by hand, because the right choice depends on you. Examples: unknown programs, browser extensions, old certificates, SSH keys and Office licences. The scan tells you how.

## What the results mean

| Result | Meaning |
|---|---|
| PASS | Good |
| WARN | Check whether you know it and want it |
| FAIL | Fix this first |
| INFO | For your information |
| SKIP | Could not be checked |

## What it checks

**Quick scan:** Microsoft Defender, detected threats, exclusions, firewall, drive encryption, Secure Boot, updates, restarts, accounts, Remote Desktop, SSH, shared folders, network type and destinations, Wi-Fi security, startup programs, trusted certificates, activation, new apps, browser extensions.

**Deep scan adds:**

- Windows hardening, such as memory integrity and password theft protection
- Signatures of running programs, services and drivers
- Suspicious command lines and scheduled tasks
- Programs and folders that other users could replace
- Less known places where malware starts from
- Disguised files, and new unsigned programs in your folders
- SSH keys without a passphrase and passwords saved in plain files (contents are never shown)
- Databases open to the network and old firewall permissions
- Failed sign-ins, account changes, cleared logs and new services

## Options for PowerShell

```powershell
powershell -ExecutionPolicy Bypass -File .\Security-Audit.ps1 -Admin -Deep -Fix -SaveReport
```

`-ResolveNames` shows names for the addresses your programs connect to, but sends those addresses to your DNS server. `-Days 60` looks further back than the normal 30 days.

## Good to know

- Keep the reports and logs private. They describe the security of this PC.
- This does not replace antivirus. Also run a Microsoft Defender offline scan now and then.
- A PASS means that check found no problem. It does not prove the PC is completely safe.
- WARN does not always mean danger. Developer tools are often unsigned.

## Licence

MIT. See [LICENSE](LICENSE).
