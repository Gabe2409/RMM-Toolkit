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
| **High** | Something shows it was meant to go unnoticed: hidden from the installed-programs list, renamed, several new tools at once, a new tool running from Downloads, a known-bad address, or a ScreenConnect client for an address you don't trust. Starts ticked. |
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
|-- lib\RMMToolkit.Removal.psm1 The only module that changes the PC.
|-- config\rmm-signatures.json  Tools known in depth; these can be removed.
|-- config\lolrmm-catalog.json  175 less common tools, by name, report only. Generated.
|-- config\ioc-watchlist.json   Your trusted hosts and tools, known-bad hosts, bait words, hiding tools.
|-- tools\Update-RmmCatalog.ps1 Refreshes the catalogue from LOLRMM.
`-- tests\                      Unit tests, and an end-to-end test for throw-away machines.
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
folders), set the service to Disabled before stopping it so it can't restart itself, and check the
result at the end.

### Other tools

1. Ends the tool's processes and services, including its Safe Mode start.
2. Runs its own uninstaller, only if that is a Windows Installer product, or a program in a protected
   folder signed by the tool's maker. Anything else is reported, never run.
3. Removes what is left: services, tasks (exported first), startup entries, its folders.
4. Moves downloaded copies to the evidence folder instead of deleting them.

Folders are deleted only if they carry one of the tool's own folder names and sit directly inside
Program Files, ProgramData or AppData. Links are removed as links; what they point to is left alone.

### ScreenConnect, step by step

| Step | Action | Safety |
|---|---|---|
| 0 | Discover instances | Refuses if >1 instance and no `-ClientId`/`-AllInstances`. Skips hosts in `trustedTenantHosts`. |
| 1 | Evidence | IOC CSV, `reg export` of service/uninstall/LSA keys, SHA256 + signature of every file, config/log copies, ScreenConnect event-log entries, zip of install folders. |
| 2 | Contain | Service set to **Disabled** then stopped (so recovery actions can't respawn it), then leftover `ScreenConnect.*` processes ended. |
| 3 | Uninstall | `msiexec /x {code} /qn /norestart` with verbose log. Product code from the Uninstall key, or from `Installer\Products` if the entry was hidden. Never executes arbitrary uninstall strings. |
| 4 | Services | `sc delete` for each targeted service still present (by exact name, so renamed services are caught) and any other `ScreenConnect*` service in scope. Services the uninstaller already removed are logged as such. |
| 5 | Remnants | Scheduled tasks (XML exported first), Run values, Startup shortcuts. |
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

Tests: `tests\Run-Tests.ps1` runs anywhere. `tests\Integration.ps1` plants fake tools, clicks through the
window, removes and verifies them; only for throw-away machines. GitHub Actions runs both on every push.

## Working with endpoint protection

The split is deliberate: the scan only reads, and the removal scripts only touch what you ticked. If AV still flags something:

1. Sign the scripts with a code-signing certificate (`Set-AuthenticodeSignature`) — the biggest single improvement.
2. Run from a consistent path and submit the files to the vendor as false positives.
3. If a specific check trips a behavioural rule, narrow or split that check. Don't obfuscate or add evasion.

## Limits

- Many tools keep no session log or delete it. An empty **Who connected** list is not proof.
- Startup entries of users who aren't signed in are not read; the scan says so.
- Copies of a tool that were both renamed and stripped of signature and product name are only noticed as
  new unsigned programs.
- Firefox is not checked.

## Credits

The catalogue comes from [LOLRMM](https://github.com/magicsword-io/LOLRMM) (Apache-2.0). Artifact
locations were checked against [RogueRMM](https://github.com/AakashRaman/RogueRMM) (MIT) and
[Scam and Remote-Access Toolkit](https://github.com/felzy613/scam-remote-access-toolkit) (MIT).
See `NOTICE`.
