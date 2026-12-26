# Changes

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
