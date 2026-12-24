# vimm-check

A PowerShell script that looks for traces of the malware that hacked download sites served on December 21 and 22, 2026. The malware is a variant of MopsStealer, which steals information and gives an attacker remote control of the PC.

Sites covered: Vimm's Lair, Ziperto, MyRealGames, Windows10Download and ETS2World.

## Read this first

**If you downloaded and ran anything from one of those sites on December 21 or 22, treat the PC as infected, even if this script finds nothing.** Take it offline, change your passwords from a different device, back up your files and reinstall Windows. The [Vimm's Lair moderator](https://vimm.net/bbs/?Post=40775) gives the same advice.

The script finds known traces. It cannot prove a PC is clean. It was tested in an isolated environment, against the malware's traces recreated from public research. It has not been run against the real malware. See [How it was tested](#how-it-was-tested).

## Run it

1. Download `vimm-check.ps1`.
2. Open PowerShell with **Run as administrator**.
3. Run this, changing the path if you saved it somewhere else:

```powershell
powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\vimm-check.ps1"
```

It does not delete, change or upload anything. It saves a copy of its output as `vimm-result.txt` next to the script. That file contains file paths and your Windows username, so check it before you share it.

## What it checks

| Check | What it looks for |
| --- | --- |
| Malware install folder | `C:\ProgramData\Windows\Microsoft`, where it puts a fake `RuntimeBroker.exe` |
| Dropped files in C:\ProgramData | Randomly named programs that the loader and its add-ons leave there |
| Malware startup tasks | The four scheduled tasks that restart it |
| Fake RuntimeBroker running right now | A `RuntimeBroker` process outside `C:\Windows\System32` |
| Malware active in memory | The named mutexes it holds while running |
| Defender told to ignore ProgramData or Temp | The Defender exclusions it adds for itself |
| Defender log | The same exclusions in Defender's history, even if they were removed later |
| Fake installer was run (Prefetch) | Windows' own record that the installer was started |
| Malware data in the registry | Where it stores its add-ons and server address |
| Live connections to its servers | Its known IP addresses and ports |
| Files from the hacked sites, or .exe files posing as zips | Zips, disc images and programs created since December 20, on all drives except system folders and AppData |

## Reading the results

- **`[ HIT]` under "Did it run on this PC?"** Treat the PC as infected. Do not end the fake `RuntimeBroker.exe` process, because that crashes Windows. Do not rely on a Defender scan either, because the malware excludes its own folders.
- **`[ HIT]` only under "Is there a bad download sitting on disk?"** You have a suspect file, but nothing shows that it ran. Delete it without opening it.
- **`[ ?? ]`** That check could not run. The usual reason is another antivirus replacing Defender.
- **`[ ok ]`** That trace was not found.

It also lists up to 25 recent zips, disc images and programs that it checked, so you can spot anything you don't recognize.

If you look by hand, Windows has its own scheduled task called `ProgramDataUpdater`. It is normal. The malware's task is `ProgramDataUpdate`, without the r.

## How it was tested

**On a real PC:** it ran on one clean Windows PC (Windows PowerShell 5.1). Every check ran, and nothing was flagged.

**In an isolated environment:** the traces the malware leaves on a PC were recreated from public research, using harmless stand-ins. The script then ran against them on PowerShell 7.4.22 on Linux. No real malware was used or rebuilt.

| Test | Result |
| --- | --- |
| Clean PC with look-alike files and tasks | No false alarms |
| One trace planted at a time (15 runs) | The right check flagged it every time, and no other check did |
| Every trace planted at once | All 11 checks flagged |
| Defender turned off | Reported as "could not check", not as clean |

**What the isolated test does not show:**

- Windows features such as Task Scheduler, Defender and the registry were stand-ins, not the real thing.
- Three spots in the script were changed so it could run there: the admin check, the drive list, and one of the three malware fingerprints, which was swapped for a harmless file's.
- The traces came from the published write-ups below. If a write-up is wrong or the malware changes, the script can miss it.

## Sources

Indicators are from these write-ups, as of December 23, 2026:

- [Censys: analysis of the campaign](https://censys.com/blog/agentic-offensive-framework-rom-game-mod-malware/)
- [StepSecurity: MopsStealer detection guidance](https://www.stepsecurity.io/blog/mops-stealer-detection-claude-developer-machines)
- [Krakz: MopsStealer analysis](https://blog.krakz.fr/articles/mops/)

Made by Jacob Borton with assistance from Claude.
