# RMM Incident Toolkit

Technician toolkit for Windows PCs hit by phishing that installs remote-access software: a fake
invitation, a fake CAPTCHA, an installer, and someone has unattended access. It finds ScreenConnect
and almost 70 other remote tools, shows who connected, and removes the ones you pick.

The scan is read-only. Nothing is removed unless you tick it, preview it and confirm it.

![The window after a scan (example data)](docs/window.png)

## Field workflow

Plug in the USB stick, double-click **`Launch.bat`** and accept the UAC prompt. The big button always
holds the next step:

1. **Scan.** Changes nothing. Lists every remote tool with the reason for its rating, where it connects
   to and when it arrived. **Who connected** shows the recorded sessions.
2. **Review and preview.** Tools that were hidden, renamed or arrived in a bunch start ticked. Everything
   else starts unticked: ask the customer. The preview lists every step and changes nothing.
3. **Disconnect.** Cable out, Wi-Fi off. Removal stays locked while an adapter still has a gateway (VPN
   adapters such as ZeroTier count). The window notices by itself when the PC is offline.
4. **Remove.** Asks once, saves evidence, then removes the ticked items.
5. **Restart while still offline, then verify.** Open `Launch.bat` again; it remembers where you were.
   Scan once more before the PC goes back online.

The state lives in the output folder, so closing the window or restarting keeps your place.

## How tools are rated

| Rating | Meaning |
|---|---|
| **High** | Something shows it was meant to go unnoticed: hidden from the installed-programs list or the service list, renamed, several new tools at once, a new tool running from Downloads, a known-bad address, or a ScreenConnect client for an address you don't trust. Starts ticked. |
| **Medium** | A remote tool that is installed or running. May well be the customer's own, so ask. |
| **Low / Info** | Leftovers of a removed tool, one of the less common tools, or on your trusted list. |

A file is identified by its signature and product name first, and by its file name second. So
`Party_Invitation.exe` is reported as AnyDesk, and an unrelated program that happens to be called
`client32.exe` is left alone. Anything that could not be read is listed as **Not checked**, so a broken
PC never looks clean by accident.

## Files

```
RMM-Toolkit\
|-- Launch.bat                  START HERE. Asks for admin once, opens the window.
|-- Toolkit-GUI.ps1             The window. No detection or removal logic of its own.
|-- ui\MainWindow.xaml          Its layout.
|-- RMM-Triage.ps1              The scan. READ-ONLY.
|-- ScreenConnect-Cleanup.ps1   Removes ScreenConnect clients.
|-- RMM-Cleanup.ps1             Removes the other tools you name.
|-- Get-InstalledPrograms.ps1   Installed-program inventory from the registry.
|-- lib\RMMToolkit.Common.psm1  Shared helpers, read-only.
|-- lib\RMMToolkit.Tools.psm1   Recognises and rates remote tools, reads session logs. Read-only.
|-- lib\RMMToolkit.Traces.psm1  What Windows still remembers about a tool. Read-only.
|-- lib\RMMToolkit.Removal.psm1 The only module that changes the PC.
|-- config\rmm-signatures.json  Tools known in depth; these can be removed.
|-- config\lolrmm-catalog.json  175 less common tools, by name, report only. Generated.
|-- config\ioc-watchlist.json   Your trusted hosts and tools, known-bad hosts, bait words, hiding tools.
|-- tools\Update-RmmCatalog.ps1 Refreshes the catalogue from LOLRMM.
`-- tests\                      Unit tests, and tests with fake and real tools for throw-away machines.
```

## Set up for your company

In `config\ioc-watchlist.json`:

- `trustedTenantHosts`: your own ScreenConnect relay. Exact hostname or a wildcard such as
  `*.mymsp.com`, not regex, so lookalike hosts can't pass. Reported as Info and left alone.
- `trustedTools`: tools you install on customer PCs, by key from `rmm-signatures.json`
  (for example `"ninjaone", "splashtop"`).
- `knownBadHosts`: confirmed attacker addresses. Always High.

## Without the window

Open **PowerShell as Administrator** in the folder.

```powershell
powershell -ExecutionPolicy Bypass -File .\RMM-Triage.ps1 -IncludeBrowser    # scan
.\RMM-Cleanup.ps1 -List                                  # what can be removed, with keys

.\ScreenConnect-Cleanup.ps1 -WhatIf                      # previews
.\RMM-Cleanup.ps1 -Tool anydesk,atera -WhatIf

.\ScreenConnect-Cleanup.ps1 -ClientId 1a2b3c4d5e6f7a8b   # remove (offline); asks per step
.\RMM-Cleanup.ps1 -Tool anydesk,atera

.\ScreenConnect-Cleanup.ps1 -VerifyOnly                  # after the restart
.\RMM-Cleanup.ps1 -VerifyOnly
```

`-SkipFileSweep` makes the scan faster but misses downloads and hiding tools.

| Exit code | Scan | Removal and verify |
|---|---|---|
| 0 | nothing notable | done, nothing left |
| 1 | medium findings | something is left |
| 2 | high findings | |
| 10 | | not administrator |
| 11 | | several ScreenConnect clients, name one |
| 12 | | nothing to remove while other clients stay |
| 13 | config file is broken | config file is broken |
| 14 | | no removable tool named |
| 15 | | Windows could not list its services or programs |

`-ExecutionPolicy Bypass` affects that one process only; machine policy is not changed. `Launch.bat` does
the same and runs `Unblock-File` on the toolkit folder. A Group Policy execution policy overrides it; on
such machines the scripts won't start.

## What a removal does

Both scripts save evidence first (registry exports, file hashes, settings and logs, a zip of the program
folders) and check the result at the end.

1. **Services.** All of a tool's services are disabled before the first one is stopped, so they can't
   start each other again. If a tool took away the administrators' right to change or even see its
   service, that right is taken back first.
2. **Programs** still running are ended.
3. **Its own uninstaller** runs only if it is a Windows Installer product, or a program in a protected
   folder signed by the tool's maker (or an unsigned stock uninstaller in the tool's own folder).
   Anything else is reported, never run. If Windows Installer can no longer uninstall a product, its
   broken registration is removed.
4. **Leftovers:** services, tasks (exported first), startup entries, including those of users who aren't
   signed in.
5. **What Windows still remembers:** firewall rules, Safe Mode start, sign-in add-ons, antivirus
   exclusions, drivers, printers, shortcuts, link handlers, file types, components, event-log sources
   and the tool's own settings keys.
6. **Folders and downloaded copies.** Folders are deleted, downloads move to the evidence folder. Files
   that are in use go while Windows restarts; the summary says which.

An item belongs to a tool because of where it points: into the tool's folder, to its program, or to its
installer. Similar names are not enough. Folders are deleted only if they carry one of the tool's own
folder names and sit directly inside Program Files, ProgramData or AppData. Links are removed as links;
what they point to is left alone. Shared parts such as the Visual C++ runtime or the Wintun driver stay.

Prefetch, event logs and other history also stay, on purpose: they show what happened.

A ScreenConnect **server** on the PC is reported and never touched.

### ScreenConnect, step by step

| Step | Action | Safety |
|---|---|---|
| 0 | Discover instances | Refuses if >1 instance and no `-ClientId`/`-AllInstances`. Skips hosts in `trustedTenantHosts`. |
| 1 | Evidence | IOC CSV, `reg export` of service/uninstall/LSA keys, SHA256 + signature of every file, config/log copies, ScreenConnect event-log entries, zip of install folders. |
| 2 | Contain | Every targeted service set to **Disabled**, then stopped (so neither recovery actions nor another service can respawn it), then leftover `ScreenConnect.*` processes ended. |
| 3 | Uninstall | `msiexec /x {code} /qn /norestart` with verbose log. Product code from the Uninstall key, or from `Installer\Products` if the entry was hidden. Never executes arbitrary uninstall strings. |
| 4 | Services | `sc delete` for each targeted service still present (by exact name, so renamed services are caught) and any other `ScreenConnect*` service in scope. Services the uninstaller already removed are logged as such. |
| 5 | Remnants | Scheduled tasks (XML exported first), Run values, Startup shortcuts, `sc-<client ID>` link handler, sign-in add-on, firewall rules, Safe Mode start and the other traces listed above. |
| 6 | LSA | Prints all three LSA package lists. A leftover ScreenConnect entry is **reported only** unless you pass `-RemoveLsaEntry`, which removes just that token, requires `msv1_0` to remain, and is backed up in step 1. |
| 7 | Folders | Only folders named `ScreenConnect*` under Program Files, ProgramData, Windows\Temp, C:\Users or the SYSTEM profiles (System32 and SysWOW64 `config\systemprofile`): AppData Local, Roaming and Temp. System32/SysWOW64 ScreenConnect DLLs are kept while still LSA-registered. |
| 8 | Verify | Full rescan; PASS/ITEMS REMAIN in `cleanup-summary.txt`. |

## Output (`C:\Users\Public\RMM-Triage\<PC>_<mode>_<timestamp>\`)

- `incident-summary.txt`: the technician report
- `customer-summary.txt`: the same in plain language, for the customer
- `findings.csv`, `sessions.csv` (who connected), `timeline.csv`, `autostart.csv`, `browser.csv`
- `installed-programs.csv`, `recent-programs.csv` (new programs and scripts in user folders)
- `recent-opened.csv`: files Windows recorded as opened, names only; the files are not read
- `technician-log.txt`, `raw\*.json`: everything in detail
- removals add `actions.csv`, `cleanup-summary.txt` and `evidence\`
- `result.json`: what the window reads

## Extending

- **Another remote tool:** add a block to `config\rmm-signatures.json`; the fields are explained at the
  top of the file. Folder rules that are too broad are refused when the toolkit starts.
- **Newer catalogue:** `.\tools\Update-RmmCatalog.ps1`, then run the tests.
- **New bait wording or hiding tool:** `lureFileNames`, `hidingToolFiles`. Leave out everyday words such
  as "setup" or "update".
- **New check:** add a read-only function to a module and a line to `$work` in `RMM-Triage.ps1`, so it
  is read alongside the others.

### Tests

GitHub Actions runs these on throw-away machines: Windows 11, Server 2022 and Server 2025 for the fake tools,
Server 2025 for real tools and everyday software. Only the first test is safe on your own PC.

| Test | What it does |
|---|---|
| `tests\Run-Tests.ps1` | Unit tests. Changes nothing, runs anywhere. |
| `tests\Integration.ps1` | Plants fake tools that hide, lock files and restart each other, clicks through the window, removes and verifies them. |
| `tests\Awkward.ps1` | The same on a PC that doesn't cooperate: files in use, no administrator rights, a removal killed halfway, broken WMI. |
| `tests\Window.ps1` | The whole job by clicking through the window, with the PC taken offline in between. |
| `tests\RealTool.ps1` | Installs one real remote tool (18 of them on GitHub), removes it and compares the PC with how it was before. Takes an installer of your own too: `-Source file:C:\x.msi -Key screenconnect`. |
| `tests\FalseAlarms.ps1` | Installs everyday software and checks that none of it is reported or would be removed. |

## Working with endpoint protection

The split is deliberate: the scan only reads, and the removal scripts only touch what you ticked. If AV still flags something:

1. Sign the scripts with a code-signing certificate (`Set-AuthenticodeSignature`) — the biggest single improvement.
2. Run from a consistent path and submit the files to the vendor as false positives.
3. If a specific check trips a behavioural rule, narrow or split that check. Don't obfuscate or add evasion.

## Limits

- The removal of ScreenConnect is tested with look-alikes, not with the real client: its maker gives the
  installer to customers only. Try it once with your own on a spare PC or virtual machine, see
  `tests\RealTool.ps1`.
- Many tools keep no session log or delete it. An empty **Who connected** list is not proof.
- Users who aren't signed in are read from a copy of their registry, which needs administrator rights. If
  that fails, the scan says so.
- Copies of a tool that were both renamed and stripped of signature and product name are only noticed as
  new unsigned programs.
- Firefox is not checked.

## Credits

The catalogue comes from [LOLRMM](https://github.com/magicsword-io/LOLRMM) (Apache-2.0). Artifact
locations were checked against [RogueRMM](https://github.com/AakashRaman/RogueRMM) (MIT) and
[Scam and Remote-Access Toolkit](https://github.com/felzy613/scam-remote-access-toolkit) (MIT).
See `NOTICE`.
