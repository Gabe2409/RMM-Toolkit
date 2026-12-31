# RMM Incident Toolkit

Technician toolkit for Windows PCs hit by phishing that installs remote-access software: a fake
invitation, a fake CAPTCHA, an installer, and someone has unattended access. It finds ScreenConnect
and about 70 other remote tools, shows how they got in and who connected, removes the ones you pick and
puts changed settings right. It also removes adware such as Wave Browser and cleans hijacked browsers.

The scan is read-only. Nothing is changed unless it is ticked and you approve it. Then one click does the whole job.

![The window after a scan (example data)](docs/window.png)

**What happened** puts the traces in order: how they got in, what they installed, what they opened.

![What happened, in order (example data)](docs/story.png)

**The report** is one short sheet for the paperwork: what is gone, what is left, what the customer has to do.

![The report (example data)](docs/report.png)

## Field workflow

Plug in the USB stick, double-click **`Launch.bat`** and accept the UAC prompt. The big button always
holds the next step:

1. **Scan.** Changes nothing. **Programs** lists each remote tool and unwanted program with the reason for its
   rating, where it connects to and when it arrived. **Findings** has everything else, **What happened** puts it in
   order, **Who connected** shows the recorded visits and what the visitors sent and ran.
2. **Look over the ticks.** Tools that scammers often use, that were hidden or renamed, or that arrived in a bunch
   start ticked, and so do findings nobody wants, such as a back door on the sign-in screen. Everything else
   starts unticked: ask the customer. **Preview first** lists every step and changes nothing.
3. **Clean this PC.** Asks once, then does the rest by itself: takes the PC offline, saves evidence and a restore
   point, removes, puts settings right and keeps the worst tools from being installed again.
4. **Restart.** The toolkit asks first. After the sign-in it opens again by itself and goes on: checks that
   everything is gone, scans once more, goes back online and opens the report. Leave the stick in.
   **Go on without a restart** skips it.
5. **Report.** One short sheet for the paperwork: what was removed and put right, what is blocked, what is
   still open and what the customer has to do. Print it or save it as PDF.

A step that fails doesn't stop the job: the rest is finished, a second try follows, and the report says what is
left. While an unwanted tool is still there, the PC stays offline.

If you want more: tick **Virus scan at the end** below the red button, and Microsoft's scanner looks over the PC when
everything else is done. **Second opinion** starts the same scan by itself. **Save job file** makes
one zip for your records with the report, logs and saved registry entries, and a checksum for each file; it holds
private details of the customer. The **[improvement file](#improvement-file)** says what worked and what didn't,
without anything about the customer.

The state lives in the output folder, so closing the window or restarting keeps your place. A second scan
marks what is new since the one before, and what is gone stays in the list, marked green. Findings without a
tick box need a person: click one and choose **Dealt with** or **False alarm**, and the report no longer lists
it as open.

### Off the internet and back

Removal waits until the PC is offline, so nobody can step in. The toolkit switches Wi-Fi off the way the button in
Windows does it, and switches off the adapter of a cable or a VPN that is still connected. If it can't, it asks you
to pull the cable and goes on by itself once the PC is offline. If only settings are ticked, the PC stays online.

It writes down what it switched off, and only that is switched on again: at the end of the job, with **Go back online**, or
when you close the window. By hand: `.\Switch-Network.ps1 -On`, or in Windows' network settings. Over Remote Desktop it
switches nothing off, because that would cut you off. If your own remote tool is connected, it warns before it starts.

## How tools are rated

| Rating | Meaning |
|---|---|
| **High** | Something shows it was meant to go unnoticed: hidden from the installed-programs list or the service list, renamed, several new tools at once, a new tool running from Downloads, a known-bad address, or a ScreenConnect client for an address you don't trust. Starts ticked. |
| **Medium** | A remote tool that is installed or running. |
| **Low / Info** | Leftovers of a removed tool, one of the less common tools, or on your trusted list. |

**Ticked from the start** are High ones and tools that scammers often use, such as ScreenConnect, AnyDesk, RustDesk, UltraViewer,
Zoho Assist, LogMeIn Rescue, Atera and MeshAgent (`abused` in `config\rmm-signatures.json`). TeamViewer, Splashtop, LogMeIn,
GoToMyPC, Chrome Remote Desktop, VNC and the like may well be the customer's own and start unticked unless they are High: ask. On a PC that belongs to a company
network, the tools of support companies start unticked as well.

**Programs that ran and are gone.** Windows remembers which programs were started, also after they were
deleted. The scan reads those records, so a remote tool that was used once and removed, or a program that
copies saved passwords, still shows up. Servers keep fewer of these records than Windows 10 and 11.

**Helper programs.** Visitors bring small programs along: to hide the mouse or their tool, to show a fake Windows
update, or to ask for the Windows PIN. The scan finds them on the disk, in zip files under Downloads, Desktop and
`C:\Users`, among the programs that ran, and in ScreenConnect's own log, which names every file that was sent even if
it is long gone. The scan covers the last 14 days (the window lets you choose), or goes back to the day the first unknown ScreenConnect client came.

A file is identified by its signature and product name first, and by its file name second. So
`Party_Invitation.exe` is reported as AnyDesk, and an unrelated program that happens to be called
`client32.exe` is left alone. Anything that could not be read is listed as **Not checked**, so a broken
PC never looks clean by accident.

## Adware and hijacked browsers

**Programs.** About 40 are known by name and removed whole. Rogue browsers (Wave Browser, OneLaunch, OneStart and
others) and fake cleaners start ticked. Shift, PC Cleaner, Driver Support and the like may have been paid for and start unticked: ask. If only
adware was found, the PC stays online and needs a restart only if a file is in use. Bookmarks of a rogue browser are saved as a web
page on the customer's desktop, which Chrome and Edge can import. Passwords are **not** saved; the window warns if there are any.
Rogue browsers are kept from being installed again.

**Chrome, Edge, Brave and other browsers of that kind.** Only the bad parts go. Bookmarks, passwords and good extensions stay.

| Found | |
|---|---|
| Another search engine, start page or home page was put in, also when it is hidden in the profile and no setting or policy shows it | ticked |
| An extension on the list of known bad ones, one that sends searches elsewhere, one from outside the store | ticked |
| An extension that only changes the new tab, or was added lately | unticked |
| Sites that may send notifications: the pop-ups in the corner of the screen | ticked, except well-known ones such as Gmail, Teams or Facebook |
| Turn website notifications off altogether, offered where pop-up sites were found | ticked |
| **Last resort:** a fresh profile that keeps bookmarks, saved passwords and history; the old one is kept for undo | unticked |

The toolkit closes the browser for this, after your one yes. It sets no policy, so the browser doesn't say it is
"managed by your organization". If the customer is signed in to the browser on other devices, the extension has to go there as well,
or the sync may bring it back; the report says so.

**Firefox.** The same rules for search, start page, extensions and pop-up sites. If the search was hijacked, Firefox starts again
with its own list of search engines, so one that the customer added by hand has to be added again. There is no fresh profile here.

**Fake virus alerts.** Many jobs begin with a page that looks like a Microsoft warning and shows a phone number. The scan looks for such
pages in the history of the last 30 days, in every browser. Likely ones appear under **What happened**, with the time. They are not on
the customer's sheet and not in the improvement file, and nothing else from the history is written down.

## Remote tools without a known name

New scam tools appear faster than any list. So the scan also shows every program that isn't signed, starts by itself and
is connected to the internet at that moment as a **Possible remote tool**. It starts unticked, because home-made and small programs
look the same: ask the customer. One tick stops it and moves it to the evidence folder, and **Undo fixes** brings it back. Only a
program that talks to an address on the known-bad list starts ticked. It stays in the list when the PC goes offline.

## What can be fixed

Findings with a tick box can be put right. Ticked from the start:

- startup entries, scheduled tasks, services, hidden WMI startup and less known startup places that run a
  suspicious command
- what a known attack such as the SCKit worm left behind: its task, startup entry and folder
- a changed sign-in setting, or a program put in front of the sign-in screen's tools
- Task Manager, the registry editor, the command prompt or Settings blocked
- bait downloads and tools that hide programs
- virus protection that is switched off

Offered, but unticked, because there can be a good reason:

- lines in the hosts file that block updates or send a website somewhere else
- a proxy, a proxy script, unusual DNS servers, port forwarding
- browser extensions and start pages forced by policy
- firewall, SmartScreen or account control off, antivirus exclusions
- local accounts, Remote Desktop and other ways in that are part of Windows
- anything else in a place from which hardly any program starts, and rules that keep cleaning tools from starting

On a PC that belongs to a company network, policies are only mentioned.

**Device management.** Whoever manages a PC through **Settings > Accounts > Access work or school** can install
programs on it without any remote tool, and scammers have begun to use that. The scan names the server and the
account. Only the customer can say whether it is theirs, so the toolkit doesn't disconnect it; the finding says
how. If you manage your customers' PCs yourself, put the address of your server on your trusted list.

**Fixes can be undone** (a hijacked search or start page and a removed extension can't) with the **Undo fixes** button or `RMM-Fix.ps1 -Undo`. Files come back too: they are
moved to the evidence folder, not deleted. The way back is stored where only administrators can write, and
isn't used if somebody changed that. Two fixes stay: virus protection that was switched back on, and a
back door on the sign-in screen.

A fix never relies on the scan's report. It reads the PC again and only touches an item that is still
exactly what you ticked.

**Restore point.** Before the first change Windows saves a restore point, once per job. Going back to it also brings
back the removed tools, so use it only if something important stopped working. Servers have none, and System Restore
that is switched off stays off; the summary says so. `-NoRestorePoint` skips it.

## Blocking removed tools

A scammer who phones again can have the same tool installed again. So Windows refuses to start the tools that
scammers often use, once they are removed. The box below the list of remote tools names them; untick it if the customer needs one. This uses App Control, which is part of Windows. Nothing of the
toolkit stays on the PC except the rules.

- A tool is recognised by its product name and original file name, and by who signed it, so renaming the
  installer doesn't help. A copy without any of these is not recognised.
- Needs Windows 10 2004 or later with its updates, Windows 11, or Server 2022 or later. Otherwise the box isn't shown.
- LogMeIn Rescue and mostly honest tools such as TeamViewer are not blocked.
- Tools on your trusted list are never blocked. If you use ScreenConnect yourself, it can't be blocked either:
  Windows can't tell your client from an attacker's.
- To allow a tool again: scan, tick **X is blocked** under **Findings**, or click **Undo fixes**.
- The report says what is blocked. PCs whose company already uses App Control keep their own rules as well;
  there the block may only work after a restart, and the toolkit says so.

## Drivers and the second opinion

**Drivers.** With the right driver, a program can switch off any virus protection. The scan compares the content of every
installed driver, and of driver files in user folders, with the list of the LOLDrivers project. **High**: made
for attacks. **Medium**: an honest driver with a known hole, in an unusual place. **Low**: the same in its
usual place, which is common on PCs with tools for fan speeds, temperatures or overclocking. Update or uninstall that program.
A driver is only kept from loading at the next start, never stopped in a running Windows, and never when disks
or the keyboard depend on it.

**Second opinion.** The toolkit knows remote tools, a virus scanner knows malware. The button starts a scan with
Microsoft Defender, updates it first if the PC is online, and also looks into the folders that Defender was told
to ignore. If another virus protection such as Bitdefender is in charge, the toolkit fetches
[Microsoft Safety Scanner](https://learn.microsoft.com/en-us/defender-endpoint/safety-scanner-download) (about 230 MB) from
Microsoft once the PC is online, starts it only if Microsoft signed it, and keeps it as `msert.exe` next to `Launch.bat` for the next PC. After
10 days it gets a new one. Nothing else is downloaded.

Defender deals with what it finds as always. What the Safety Scanner finds, and what lies in ignored folders, is listed under **Findings**.
Nothing there is ticked by itself, because the scanner flags harmless programs too: look at the name and the place. What you tick is
moved to the evidence folder and can be undone. Files in places the toolkit doesn't touch are listed without a tick box: start
`msert.exe` by hand for those.

## Staying up to date

When the window opens on a PC with internet, it asks GitHub for the number of the newest version. If yours is
older, a yellow button **Get version ...** appears at the top. One click downloads it, checks it and puts it over
the old one; then the window opens again and says what is new. Nothing is ever installed without that click.

- **Update your stick on your own PC**, not on a customer's: something hidden there could interfere.
- **What stays:** your settings, your `company.json` and every file that isn't part of the toolkit. If you
  changed another file in `config`, your version is saved next to the new one and the Log tab names it.
- **What is checked:** the checksum of the download, that it is newer than yours, and that every file fits the
  list in it. The toolkit also refuses a connection that something on the PC reads along: a virus scanner or
  company filter can do that, and so can an attacker. Then download the new version on another PC.
- **Stick pulled out halfway?** The next start finishes the update. You never get a mixture of two versions.
- **Without internet**, the button says how old your copy is once that is three months or more.
- Each start compares the toolkit's files with `checksums.txt` and warns if one is damaged or changed. That
  finds a worn-out stick, not an attacker who changes the list as well.

By hand: unpack the [newest version](https://github.com/Gabe2409/RMM-Toolkit/releases/latest) over the old folder.
Versions before 2.5.0 can only be updated that way.

GitHub fetches the lists of LOLRMM, LOLDrivers and bad extensions once a week. If there is something new, it builds the next
version, runs the tests on Windows and opens a pull request. Merging it publishes the version.

## Improvement file

After each scan and each check, the toolkit writes a small text file into its own folder `improvement`, one per
job. On a USB stick they collect there. Nothing is sent by itself: open it, read it, then send it in.

Nothing in it is copied from the PC. The toolkit only notes which of its own sentences came up, with a `*` where a
name, path or address was filled in: `Folder: *`. Besides that, it holds

- the version of the toolkit and of Windows, what was done, how long it took and how it ended
- which known remote tools were found, how they were rated and whether they were removed
- which steps failed, with the kind of error, and what was still there afterwards
- which findings the newest scan still has, and which version of the toolkit found them
- which findings you marked as dealt with or as a false alarm
- checksums of programs that were rated High

It holds no names, no computer name, no addresses, no paths, no IDs of clients, and not when it was.

## Files

```
RMM-Toolkit\
|-- Launch.bat                  START HERE. Asks for admin once, opens the window.
|-- Toolkit-GUI.ps1             The window. No detection or removal logic of its own.
|-- ui\                         Its layout, and the settings window.
|-- RMM-Triage.ps1              The scan. READ-ONLY.
|-- ScreenConnect-Cleanup.ps1   Removes ScreenConnect clients.
|-- RMM-Cleanup.ps1             Removes the other tools you name.
|-- RMM-Fix.ps1                 Puts ticked findings right, and undoes it.
|-- Switch-Network.ps1          Takes the PC off the internet and puts it back.
|-- Second-Opinion.ps1          Starts Microsoft's virus scanner and reads its answer.
|-- Update-Toolkit.ps1          Looks for a new version and installs it.
|-- Get-InstalledPrograms.ps1   Installed-program inventory from the registry.
|-- lib\RMMToolkit.Common.psm1  Shared helpers, read-only.
|-- lib\FileSweep.cs           The search through user folders, compiled by Windows when a scan starts. Read-only.
|-- lib\RMMToolkit.Tools.psm1   Recognises and rates remote tools, reads session logs. Read-only.
|-- lib\RMMToolkit.Settings.psm1 Checks settings and pasted commands, says how to fix them. Read-only.
|-- lib\RMMToolkit.Hidden.psm1  Hidden startup places, device management, known attacks. Read-only.
|-- lib\RMMToolkit.Drivers.psm1 Drivers that attackers bring along. Read-only.
|-- lib\RMMToolkit.Block.psm1   Writes and reads the rules that keep removed tools from starting.
|-- lib\RMMToolkit.OneClick.psm1 The one-click job: what comes next, across a restart, and the network.
|-- lib\RMMToolkit.Scanner.psm1 Finds and runs Microsoft's scanners.
|-- lib\RMMToolkit.Browser.psm1 Extensions, search, start pages and notifications of all common browsers.
|-- lib\RMMToolkit.History.psm1 Programs that ran and are gone, what is new since the last scan. Read-only.
|-- lib\RMMToolkit.MySettings.psm1 Reads and saves your own settings.
|-- lib\RMMToolkit.JobFile.psm1 Packs the job file.
|-- lib\RMMToolkit.Improve.psm1 Writes the improvement file.
|-- lib\RMMToolkit.Update.psm1  Downloads a new version, checks it and puts it in place.
|-- lib\RMMToolkit.Report.psm1  The story, the short report, the abuse report. Reads nothing.
|-- lib\RMMToolkit.Traces.psm1  What Windows still remembers about a tool. Read-only.
|-- lib\RMMToolkit.Removal.psm1 Every change to the PC goes through this one.
|-- config\rmm-signatures.json  Tools known in depth; these can be removed.
|-- config\lolrmm-catalog.json  170 less common tools, by name, report only. Generated.
|-- config\bad-drivers.txt      Fingerprints of dangerous drivers. Generated.
|-- config\bad-extensions.txt   IDs of known bad browser extensions. Generated.
|-- config\my-settings.json     Your own settings, saved by the window. Not in the download.
|-- config\ioc-watchlist.json   Known attacks, bait words, hiding tools, password tools, known DNS servers.
|-- config\company.json         Where customers report fraud, for the report.
|-- improvement\                One improvement file per job. Not in the download.
|-- checksums.txt               Every file of the download with its checksum.
|-- tools\Update-Lists.ps1      Refreshes the lists below and makes the next version out of it. Weekly on GitHub.
|-- tools\Update-RmmCatalog.ps1 Refreshes the catalogue from LOLRMM.
|-- tools\Update-DriverList.ps1 Refreshes the driver list from LOLDrivers, with tools\loldrivers-json.py.
|-- tools\Update-ExtensionList.ps1 Refreshes the extension list from chrome-mal-ids.
`-- tests\                      Unit tests, and tests with fake and real tools for throw-away machines.
```

## Set up for your company

Click **Settings** at the top of the window:

![The settings window (example data)](docs/settings.png)

- **Your company**: name, phone, email and website for the top of the report.
- **Your own ScreenConnect addresses**: clients that connect there are reported as yours and never ticked.
  Exact address, or a wildcard such as `*.my-company.com`. An address that many companies share, such as
  `*.screenconnect.com`, is refused: it would trust attackers as well.
- **Remote tools your company installs**: reported as expected on every PC.
- **Known-bad addresses**: whatever connects there is High.

The buttons in a row, **My company uses this** and **Attacker: remember this address**, do the same for the
tool in front of you. Then scan again.

All of it is saved in `config\my-settings.json`. The download doesn't contain that file, so your settings
stay when you copy a new version over the old folder. Copy the file to give your colleagues the same settings.

Rarely needed: `config\ioc-watchlist.json` has the same lists for a toolkit you hand out yourself
(`trustedTenantHosts`, `trustedTools`, `knownBadHosts`), and `knownDnsServers` and `protectedSites`, DNS
servers that are normal and sites that must not be blocked. `config\company.json` has `reportTo`, where your
customers report fraud; the two that are in it are for the United States.

## Without the window

Open **PowerShell as Administrator** in the folder.

```powershell
powershell -ExecutionPolicy Bypass -File .\RMM-Triage.ps1 -IncludeBrowser    # scan, with browsers
.\RMM-Cleanup.ps1 -List                                  # what can be removed, with keys

.\ScreenConnect-Cleanup.ps1 -WhatIf                      # previews
.\RMM-Cleanup.ps1 -Tool anydesk,atera -WhatIf
.\RMM-Fix.ps1 -Id fix:1a2b3c4d5e6f -WhatIf               # ids are in findings.csv and in -List

.\ScreenConnect-Cleanup.ps1 -ClientId 1a2b3c4d5e6f7a8b   # remove (offline); asks per step
.\RMM-Cleanup.ps1 -Tool anydesk,atera
.\RMM-Fix.ps1 -Id fix:1a2b3c4d5e6f

.\ScreenConnect-Cleanup.ps1 -VerifyOnly                  # after the restart
.\RMM-Cleanup.ps1 -VerifyOnly
.\RMM-Fix.ps1 -VerifyOnly

.\RMM-Fix.ps1 -Undo                                      # put the last fixes back as they were

.\Switch-Network.ps1 -Off                                # offline; -On puts back what it switched off
.\Second-Opinion.ps1                                     # Microsoft's scanner; -Scan Full for every file, -MaxMinutes 30 to stop earlier
.\Update-Toolkit.ps1                                     # is there a new version? -Install puts it in place
```

`-SkipFileSweep` makes the scan faster but misses downloads and hiding tools.

| Exit code | Scan | Removal, fixes, verify |
|---|---|---|
| 0 | nothing notable | done, nothing left |
| 1 | medium findings | something is left |
| 2 | high findings | |
| 10 | | not administrator |
| 11 | | several ScreenConnect clients, name one |
| 12 | | nothing to remove while other clients stay |
| 13 | config file is broken | config file is broken |
| 14 | | no removable tool or valid fix named, or nothing to undo |
| 15 | | Windows could not list its services or programs |
| 16 | | stopped by an unexpected error |

`Second-Opinion.ps1`: 0 = nothing found, 2 = something found, 1 = didn't finish, 17 = no scanner can be used here.
`Switch-Network.ps1`: 0 = done, 1 = something is still online or stayed off, 10 = not administrator, 16 = used through Remote Desktop.
`Update-Toolkit.ps1`: 0 = newest version, or it is now, 2 = there is a newer one, 1 = didn't work.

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
| 6 | Sign-in list (LSA) | Takes the client's sign-in add-on off the list that Windows reads at every start. The list is saved in step 1. Only entries of removed clients go, never those of a client that stays, never anything else, and only while Windows' own `msv1_0` stays on the list. |
| 7 | Folders | Only folders named `ScreenConnect*` under Program Files, ProgramData, Windows\Temp, C:\Users or the SYSTEM profiles (System32 and SysWOW64 `config\systemprofile`): AppData Local, Roaming and Temp. System32/SysWOW64 ScreenConnect DLLs are kept while still LSA-registered. |
| 8 | Verify | Full rescan; PASS/ITEMS REMAIN in `cleanup-summary.txt`. |

## Output (`C:\Users\Public\RMM-Triage\<PC>_<mode>_<timestamp>\`)

- `report.html`: the short sheet for the paperwork. The **Report** button writes it new with everything done so far
- `abuse-report.txt`: the attacker's servers, client IDs and installer hashes, ready to paste into the report
  form of the tool's maker, who can close the account. Names no customer
- `findings.csv`, `sessions.csv` (who connected), `timeline.csv`, `autostart.csv`, `browser.csv`
- `installed-programs.csv`, `recent-programs.csv` (new programs and scripts in user folders)
- `commands.txt`: the scripts that visitors ran through ScreenConnect, and PowerShell that ran something it fetched
  from the internet, in full. Can hold passwords. Windows keeps the command line of every PowerShell start, but the
  text of a script only when something in it is odd, and ScreenConnect deletes most of its own afterwards, so a
  command may still be known by its length only
- `recent-opened.csv`: files Windows recorded as opened, names only; the files are not read
- `programs-run.csv`: programs Windows recorded as started, deleted ones too
- `technician-log.txt`, `raw\*.json`: everything in detail
- removals and fixes add `actions.csv`, `cleanup-summary.txt` and `evidence\`; fixes keep the way back in `evidence\undo\`
- `result.json`: what the window reads. Next to the folders, `marks.json` holds what you said about findings,
  `one-click.json` how far the job is, and `network-off.json` what has to be switched on again

## Extending

- **Another remote tool:** add a block to `config\rmm-signatures.json`; the fields are explained at the
  top of the file. Folder rules that are too broad are refused when the toolkit starts.
- **Newer lists:** GitHub does this every week. By hand: `.\tools\Update-RmmCatalog.ps1` for the remote tools;
  `tools\loldrivers-json.py` and then `.\tools\Update-DriverList.ps1` for the drivers. Then run the tests.
- **What a tool is blocked by:** the optional `block` field in `config\rmm-signatures.json`, exact product and file names.
- **New bait wording or helper program:** `lureFileNames`, `hidingToolFiles`, `passwordToolFiles`,
  `pinToolFiles`, `coverToolFiles`, `defenderToolFiles`. Leave out everyday words such
  as "setup" or "update".
- **Another known attack:** add a block to `knownAttacks` in `config\ioc-watchlist.json`: client IDs, addresses,
  names of tasks, startup entries, folders and programs, and the advice to show.
- **ScreenConnect version that counts as safe** for your own clients: `safeVersions` in the same file.
- **New check:** add a read-only function to a module and a line to `$work` in `RMM-Triage.ps1`, so it
  is read alongside the others.

### Tests

GitHub Actions runs these on throw-away machines: Windows 11, Server 2022 and Server 2025 for the fake tools,
Server 2025 for real tools and everyday software, and Server 2019, which has the same core as Windows 10, in a
virtual machine that can restart. Only the first test is safe on your own PC.

| Test | What it does |
|---|---|
| `tests\Run-Tests.ps1` | Unit tests. Changes nothing, runs anywhere. |
| `tests\Integration.ps1` | Plants fake tools that hide, lock files and restart each other, clicks through the window, removes and verifies them. |
| `tests\Fixes.ps1` | Plants more than 30 changed settings, back doors, hidden startups and baits, then scans, fixes, verifies and undoes them and compares each one. Also tries a forged report. |
| `tests\Awkward.ps1` | The same on a PC that doesn't cooperate: files in use, no administrator rights, a removal killed halfway, another program holding a user's registry open, broken WMI. |
| `tests\Block.ps1` | Blocks a harmless program, checks that Windows refuses it and nothing else, and lifts it again. The rules must equal those of Microsoft's own command. |
| `tests\Opinion.ps1` | Asks both scanners of Microsoft, with the harmless EICAR test file. |
| `tests\Update.ps1` | Builds two versions and installs one over the other, by script and by clicking: damaged download, file in use, stopped halfway, somebody reading along. Also asks the real GitHub. |
| `tests\Window.ps1` | The whole job with one click in the window, which takes the PC offline and back. |
| `tests\OneClick.ps1` | The same with a real restart in the middle, in a virtual machine: the window opens again by itself and finishes the job. |
| `tests\Restart.ps1` | Real restarts, in a virtual machine (`tests\vm`): files in use are gone afterwards, and a tool that puts itself back is noticed and removed for good. |
| `tests\RealTool.ps1` | Installs one real remote tool (18 of them on GitHub), removes it and compares the PC with how it was before. Takes an installer of your own too: `-Source file:C:\x.msi -Key screenconnect`. |
| `tests\FalseAlarms.ps1` | Installs everyday software and checks that none of it is reported or would be removed. |

### Publishing a version

Raise the number in `Get-ToolkitVersion` in `lib\RMMToolkit.Common.psm1`, describe the changes in `CHANGELOG.md`
and merge both into `main`. GitHub runs the unit tests and publishes the zip with its SHA256 checksum; everybody's
toolkit then offers it. Without a new number nothing is published. If something went wrong on the way, open
**Actions > release** and press **Run workflow**.

The weekly job needs **Settings > Actions > General > Allow GitHub Actions to create and approve pull requests**.
Without it you get an issue with a link that opens the pull request. GitHub switches weekly jobs off in a
public repository where nothing happens for 60 days: then press **Enable workflow** under **Actions > lists**.

## Working with endpoint protection

The split is deliberate: the scan only reads, and the removal scripts only touch what you ticked. If AV still flags something:

1. Sign the scripts with a code-signing certificate (`Set-AuthenticodeSignature`) — the biggest single improvement.
2. Run from a consistent path and submit the files to the vendor as false positives.
3. If a specific check trips a behavioural rule, narrow or split that check. Don't obfuscate or add evasion.

## Limits

- The automatic tests remove look-alikes of ScreenConnect, not the real client: its maker gives the installer to
  customers only. On a real job the toolkit removed versions 24.3, 25.2 and 26.7. To try it with your own client
  on a spare PC or virtual machine, see `tests\RealTool.ps1`.
- Many tools keep no session log or delete it. An empty **Who connected** list is not proof.
- Users who aren't signed in are read from a copy of their registry, which needs administrator rights. If
  that fails, the scan says so.
- Copies of a tool that were both renamed and stripped of signature and product name are only noticed as
  new unsigned programs.
- Pasted commands: Windows keeps the Run box's history but not the time of each entry, only of the newest.
  Commands pasted into the address bar of the browser leave no trace.
- **What happened** is put together from what Windows and the tools recorded. If a download is named as the
  way in, it is the likely one, not proof.
- Device management: the toolkit reads which server manages the PC, it doesn't disconnect it.
- A **Possible remote tool** has to be connected during a scan. One that was asleep is only noticed by where it starts from.
- After an unknown tool was moved away, its startup entry may stay behind, pointing to nothing.
- The Safety Scanner next to another virus protection was tried on one real PC, with Bitdefender Total Security. Others were not tried.
- A block stops programs. It can't stop a customer from being talked into another remote tool.

## Credits

The catalogue comes from [LOLRMM](https://github.com/magicsword-io/LOLRMM) (Apache-2.0), the driver list from
[LOLDrivers](https://github.com/magicsword-io/LOLDrivers) (Apache-2.0). The format of App Control rule files was learned from
[WDACTools](https://github.com/mattifestation/WDACTools) (BSD-3-Clause). Artifact
locations were checked against [RogueRMM](https://github.com/AakashRaman/RogueRMM) (MIT) and
[Scam and Remote-Access Toolkit](https://github.com/felzy613/scam-remote-access-toolkit) (MIT). Which hidden
startup places are worth a look was checked against [PersistenceSniper](https://github.com/last-byte/PersistenceSniper)
and [Trawler](https://github.com/joeavanzato/Trawler); no code was taken from either.
See `NOTICE`.
