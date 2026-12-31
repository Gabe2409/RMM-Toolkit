# Changes

## 2.13.0

- **Faster scan.** On five test PCs with 234,000 files, a scan took a fifth to almost half less time than with 2.12.1 when Windows
  still had the files in memory. The first scan after a start took up to 30% less; on two of the five hardly any less.
- The search through user folders is now compiled and looks in several folders at once.
- Drivers, signatures and the makers of programs are read several at a time instead of one by one.
- Windows' PowerShell logs are read without writing out the message of every entry.
- The log and the improvement file say how many seconds each part of a scan took.

## 2.12.1

- **Fewer false alarms**, found on a PC full of developer tools. Thunderbird's own password file, portable browsers and a freshly
  installed Spotify no longer count as stolen passwords, so the sheet no longer tells the customer to change them all.
- **Second opinion with Bitdefender:** works on a real PC with Bitdefender Total Security. The setting that keeps Microsoft Defender
  off is no longer called a virus while another virus protection is on.
- Hidden accounts that Codex and Odoo make for their own parts are only mentioned, unless one is an administrator or may use
  Remote Desktop.
- ZeroTier's usual folder and NordVPN's DNS servers are no longer called unusual. Pages on the PC itself (localhost) are no
  longer ticked as pop-up sites.
- Big PCs are searched further: up to 200,000 folders in user folders instead of 40,000, still for 90 seconds at most.
- A scan made with another version of the toolkit says so: scan again.

## 2.12.0

- **The second opinion works next to Bitdefender and others.** The toolkit fetches Microsoft's Safety Scanner itself once the
  PC is online, starts it only if Microsoft signed it, and keeps it on the stick for 10 days. Not yet tried next to a real Bitdefender.
- **Virus scan at the end.** A tick below the red button adds the scan to the job. The window remembers your choice.
- **What the scan finds can be removed.** Each file is listed with a tick box, unticked, because the scanner flags harmless
  files too. What you tick is moved to the evidence folder and can be undone.
- **Firefox, the same as Chrome.** A hijacked search, start page and pop-up sites are found, ticked and taken out.
- **Fake virus alerts.** The scan looks for pages of the "call Microsoft" kind in the browser history of the last 30 days
  and shows them under What happened, never on the customer's sheet.
- **Possible remote tools.** A program without a signature that starts by itself and is connected to the internet is shown even if nobody
  has a name for it. Unticked; one tick stops it and moves it away, with undo.
- **New names:** InfraSync / SysCore Agent with its servers and the scheduled tasks that bring it back, and nine programs of
  the TamperedChef kind, such as S3-Forge, ManualFinder and JustAskJacky.
- Firefox's own parts are no longer listed as extensions that were added lately.

## 2.11.0

- **Adware goes by name.** Wave Browser, OneLaunch, OneStart, WebDiscover, fake cleaners and about 30 others are removed
  whole. Rogue browsers and clear fakes start ticked. Cleaners the customer may have paid for start unticked: ask.
- **Bookmarks first.** Before a rogue browser is removed, its bookmarks are saved on the customer's desktop for Chrome or
  Edge to import. If passwords are saved in it, the window warns; the toolkit doesn't copy them.
- **Hijacked search and new tab in Chrome and Edge.** Finds the kind that sits in the browser profile, where no setting and
  no policy shows it, and takes out only that.
- **Bad extensions** are recognised by a public list of about 8,000 (updated weekly), or because they take over the
  search. They are removed, and so is the order that would install them again.
- **Pop-up notifications.** Sites that spam the desktop are blocked, and website notifications can be turned off
  altogether, without the message "managed by your organization". Gmail, Teams, Facebook and other well-known sites stay.
- **Last resort: a fresh browser profile** with the old bookmarks, saved passwords and history. Never ticked by itself, can be undone.
- **The browser check always runs**, and the toolkit closes open browsers itself after you said yes once.
- **Only adware? Then the PC stays online**, and restarts only if a file is in use. The report doesn't talk about remote access either.

## 2.10.0

- **One click for the whole job.** After the scan, **Clean this PC** asks once and does the rest: it takes the PC
  offline, removes, asks before it restarts, opens again by itself after the sign-in, checks, scans once more, goes
  back online and makes the report. A step that fails doesn't stop the others; the report says what is left.
- **The toolkit switches the internet off and on itself.** Wi-Fi is switched off the way the button in Windows does
  it; a network cable's adapter is switched off. It notes what it switched off and only switches that on again. While
  an unwanted tool is still there, the PC stays offline. **Go back online** does it by hand.
- **It asks where it matters.** Before a job that takes the PC offline it warns when your own remote tool is connected.
  A job from the day before doesn't go on without a yes.
- **Remote tools that scammers often use start ticked**, even when nothing else about them is suspicious. TeamViewer,
  Splashtop, Chrome Remote Desktop, VNC and other mostly honest ones start unticked, unless something about them is.
- **Blocking is on by default** for the tools that are often misused, ScreenConnect first of all. LogMeIn Rescue is removed, but not blocked.
- **A short report.** One sheet for the paperwork, readable at a glance: what was removed, what was put right, what is
  blocked, what is still open and what the customer has to do. The details stay in the files. It only says "blocked"
  or "fixed" when the check agrees.
- **Fixes can still be undone after a new scan**, for a week.

## 2.9.0

- **What the visitors ran.** ScreenConnect's log only says that a command ran and how long it was. The scan now also
  reads the scripts that still lie in ScreenConnect's temp folder, the copies Windows keeps of PowerShell scripts with
  something odd in them, and the command lines PowerShell was started with. It says who ran what and which addresses it talks to; a hidden (encoded) command is
  made readable. The whole text is in `commands.txt`. The removal keeps these scripts before it deletes their folder.
- **PowerShell that fetched something from the internet and ran it** is listed as a hint, because installers do that
  too. With a known-bad address or typical bait in it, it is High.
- **Emptied logs.** Says when somebody emptied Windows' own logs, and who.
- **HeartbeatRM and JumpCloud** can be removed. Until now they were only named.

## 2.8.0

- **The report shows the newest scan.** "What happened" and "Who connected" always came from the first scan of a
  job, so a second one that looked further back never showed up there. Now they come from the scan that looked back
  furthest, plus visits that came later. The top of the page names the last scan.
- **What became of each finding.** What an earlier scan found and the new one doesn't stays in the list, marked
  **Gone**. Findings without a tick box can be marked as **Dealt with** or **False alarm**; the report no longer
  lists them as open. A scan that looks back less than the one before no longer calls older files
  gone, and one that looks back further no longer calls them new.
- **Files directly in `C:\Users` can be removed.** They were found, but had no tick box: the rule that protects the
  users' folders there also covered files.
- **More clients put in by visitors.** When somebody sends ScreenConnect's own installer over and runs it, the scan now
  says so, with names and how often. Before, it left that out.
- **Findings from a log say so.** What a visitor ran once has nothing to tick; a file that is still here has its own line.
- **Improvement file.** After each job the toolkit writes what worked and what didn't, without anything about the
  customer: only its own sentences, with a `*` for every name, path and address. Nothing is sent by itself.

## 2.7.1

- **After an update the window offers the removal again.** Failed tries of an older version no longer count. In 2.7.0
  you had to scan first, and only then could the new version remove what the old one had left behind.
- **Four known-bad addresses.** ScreenConnect servers from a confirmed case are on the list of known-bad addresses.

## 2.7.0

Improved after a real job: a PC with several unknown ScreenConnect clients.

- **"Something is still there" no longer comes back forever.** ScreenConnect puts an add-on on the list that Windows
  reads when somebody signs in. With several clients of the same version, uninstalling leaves such an entry behind.
  The removal skipped it, but the check complained about it each time. Now it is removed, and saved first. What a
  client left behind that is long gone can be removed as well.
- **No endless loop.** If something is still there after the second try, the window says what it is and what to do,
  instead of offering the same step again.
- **Who connected, readable.** One line per person with first and last day. Before, the list also counted the
  client's network errors and every single file.
- **What the visitors did.** The scan reads which files they sent and ran, from ScreenConnect's own log, also when the
  files are gone. It knows the usual helpers: programs that hide the mouse, show a fake Windows update, or ask for the
  Windows PIN. If one of those ran, the report says to change the PIN.
- **The real beginning.** The scan goes back to the day the first unknown client came, instead of always 14 days. The
  report says since when bank statements should be checked.
- **Zip files.** Helper programs inside a zip are found by their names, without unpacking it.
- **Other virus protection.** The scan names the program in charge and says if it is off, paused or out of date. The report then asks for a full scan with that one.
- **Fewer false alarms.** Apps from the Microsoft Store that start by themselves are no longer called unsigned.
- **Clearer report.** "Removed, but something is left" with the name of it, several clients of one tool in one line,
  and a reason more: hidden from the list of installed programs.

The switch `-RemoveLsaEntry` is gone; the removal does it by itself.

## 2.6.0

- **A report on one page.** The **Report** button opens the whole job in the browser: the result on top, then which
  remote tools were there and what became of each, what happened, who connected, other findings, what was done and
  what is still to do, with boxes to tick. A button prints it or saves it as PDF. It is always one page, on Letter
  and A4: long lists are cut and name the file that has the rest. It replaces the text report.
- **No more customer letter.** What the customer should do now is a short list in the report. Your company name and
  phone number are at the top.
- **More honest about the end.** The report says "removed" only for what is really gone. If a later scan finds a tool
  or a changed setting again, it says that it came back.

## 2.5.0

- **Updates itself.** When a new version is out, a yellow button at the top of the window says so. One click
  downloads it, checks it and puts it in place. Your settings and your own files stay, and an update that is cut
  off, for example because the stick was pulled out, is finished at the next start.
- **New lists every week.** GitHub fetches the lists of less common remote tools and dangerous drivers once a
  week, tests them on Windows and offers them as a new version.
- **Fits small screens.** On laptops with little room or enlarged text the buttons at the bottom were off the screen.
- **Notices damage.** The window warns when a file of the toolkit is damaged, missing or changed, and says when
  your copy is three months old or more.

To get this version, unpack it over the old folder once. From here on the button does it.

## 2.4.0

- **Block removed tools.** Tick one box and Windows refuses to start the removed remote tools if somebody installs
  them again, also under another file name. It uses App Control, a part of Windows, so nothing of the toolkit has to
  keep running. Works on Windows 10 (2004 and later, with updates), 11 and Server 2022 and later, usually without a
  restart, and can be undone. The scan says what is blocked and which starts were refused.
- **Restore point.** Before the first change Windows saves a restore point, as an extra way back next to the undo.
  Not on servers, which have none, and not where System Restore is switched off.
- **Dangerous drivers.** The scan compares every driver with the list of the LOLDrivers project: 1,934 fingerprints
  of drivers that attackers bring along to switch off virus protection. Works offline. It also says when
  Windows' own list of refused drivers was switched off.
- **Second opinion.** A new button lets Microsoft Defender look over the PC, also into folders it was told to
  ignore, or Microsoft Safety Scanner if you have it on the stick. The answer goes into the report and the letter.
- **Rules by others.** The scan reports App Control rules that keep virus protection or cleaning tools from starting.
- When a tool has to be removed by hand and one of its files is still in use, its line in the installed programs now
  goes at once, not only after another run. Start menu entries that open a tool's text files in another program go too.
- Tick boxes and filters in the window now also react at once when they are used with a screen reader.

## 2.3.0

- **SCKit worm (RelayTrap).** This worm spreads through ScreenConnect, from support companies to their customers.
  The scan recognises it by its client IDs, servers, task, startup entry, folder and event log lines, ticks its
  parts for removal and warns you not to work on the PC through a ScreenConnect session.
- **Device management by a stranger.** A PC enrolled at a management server can be controlled without any remote
  tool. The scan lists who manages the PC. An unknown server is rated High when it is new, and no longer makes the
  toolkit treat changed settings as "set by the company".
- **Hidden ways to start.** More than 30 less known places from which Windows starts something by itself, among them
  sign-in scripts, the command prompt's autorun, PowerShell profiles, print monitors and the DLLs of services.
  Most can be fixed, with undo. What Windows needs to start or to sign in is only reported.
- **Blocked cleaning tools.** Rules that keep Windows' own tools or an antivirus from starting.
- Your own ScreenConnect client is mentioned when somebody switched off its automatic start, or when it is an old
  version with the hole the worm uses (CVE-2026-84869, closed in 26.6.5).

## 2.2.0

- **Programs that ran and are gone.** The scan reads Windows' records of started programs, so a remote tool
  that was used once and deleted, or a program that copies saved passwords, still shows up.
- **New since the last scan.** A second scan marks what is new and says how much is gone. Findings about the
  past that you have already seen no longer make a clean PC look infected.
- **Settings window.** Your company, your own addresses and tools, known-bad addresses. Saved in a file of
  its own, so a new version keeps it. Two buttons in each row do the same for the tool in front of you.
- **Browser clean-up.** Blocks sites that send fake virus warnings as notifications, and removes extensions that
  were loaded from a folder. Both can be undone.
- **Job file.** Reports, letter, logs and saved registry entries of one job in one zip, with checksums.
- Three more tools seen in scams: MSP360, Faronics Deploy and Nvalt.
- Programs that hide the screen, switch off Defender or read saved passwords are recognised by name.
- Fixed: extensions in Opera and Opera GX were not checked.
- Fixed: the window did not open on Windows 10 1809 and Server 2019 without .NET 4.8.
- Fixed: files that Defender is told to ignore were missed in the seconds in which Defender updates itself.
- Fixed on Windows 10: with an older version of Defender, the list of files it is told to ignore was not checked.
- Fixed: when a service kept a signed-out user's registry open, the PC had to be restarted before that user could sign in.
- Windows' own accounts, made while Windows is installed, are no longer reported as new accounts.

## 2.1.0

- **Fixes with undo.** The scan now finds, and `RMM-Fix.ps1` puts right, what visitors leave behind besides
  remote tools: startup entries, scheduled tasks, services, WMI startup, sign-in back doors, extra accounts,
  port forwarding, blocked Windows tools, bait downloads. Every fix is previewed first and can be undone,
  except switching virus protection back on and closing a back door on the sign-in screen.
- **Changed settings.** Hosts file, proxy, DNS servers, forced browser extensions and start pages, firewall,
  SmartScreen, account control, antivirus exclusions.
- **Browsers.** Firefox, Opera and Vivaldi too, all profiles, and extensions that didn't come from a store.
- **What happened.** Commands pasted into the Run box, where a file was downloaded from, and a timeline that
  puts download, installation, sessions and opened files in order.
- **Customer letter.** One printable page for the whole job, with your company name.
- **Abuse report.** The attacker's servers and client IDs, ready to paste into the tool maker's form.
- A zip with a checksum for each version.

## 2.0.0

- New window with one button that always holds the next step.
- 70 remote tools recognised in depth and removable, 175 more by name.
- Hidden, renamed and self-restarting tools, users who aren't signed in, PCs with broken WMI.
- Removes what Windows remembers about a tool: firewall rules, drivers, sign-in add-ons, Safe Mode entries and more.
- Reads the PC in parallel.

## 1.2.0

- ScreenConnect services by name, folders in the SYSTEM profile.

## 1.1.0

- Deeper startup and snooping checks.

## 1.0.0

- First version.
