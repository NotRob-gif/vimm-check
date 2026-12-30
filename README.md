# vimm-check

A standalone Windows PowerShell script for people who downloaded files from **Vimm's Lair, Ziperto, MyRealGames, Windows10Download or ETS2World** during the December 21–22, 2026 incident. It checks for three published malware samples and related signs of MopsStealer activity.

**If you ran a suspect download, treat the PC as compromised even if the scan finds nothing.** Disconnect the PC from the network. Use a trusted device to secure accounts, change passwords and revoke sessions. Plan a clean Windows reinstall. For a managed PC, contact your security team before making changes. See the [Vimm's Lair moderator's guidance](https://vimm.net/bbs/?Post=40775).

## Can it find a renamed file?

Yes, if the file still contains the same bytes as one of the three known samples and the scanner can read it. The scanner checks file size first to avoid hashing every file on the drive. For a matching size it compares the full SHA-256 digest with the published digest for that size. **A filename or size match alone never produces an exact alert.**

For example, renaming a matching file from `game.zip` to `update.dat` leaves its hash unchanged. Changing its contents or putting it inside a real archive can prevent a match. The scanner never extracts archives or runs the files it inspects.

## Run a scan

1. Save [vimm-check.ps1](vimm-check.ps1) in a local folder you trust. Review the script before giving it administrator rights. It does not need the tests or any additional downloads.
2. On Windows, open **Windows PowerShell** as administrator. The script targets Windows PowerShell 5.1 or later.
3. Run the command below. Adjust the path if you saved the script elsewhere.

```powershell
powershell.exe -NoProfile -File "$HOME\Downloads\vimm-check.ps1"
```

If Windows blocks a downloaded script, consult [Microsoft's execution policy guidance](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1). On a personal PC, only after reviewing and trusting this scanner, you can use **Properties → Unblock** on the scanner file and run the command below. This sets the policy for that process only. Never unblock a suspect download. On a managed PC, follow your organization's policy.

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "$HOME\Downloads\vimm-check.ps1"
```

The scanner does not stop processes, change Defender settings, delete files or upload results.

The scan checks ready fixed and removable drives and may take several minutes. It saves `vimm-result.txt` beside the script. If that name already exists, the new report gets a timestamp. Only the Windows account that ran the scan and administrators can open a report. **Keep reports private.** They can include usernames, paths from multiple profiles, registry locations and IP addresses. The repository ignores these reports by default.

## Read the results

| Label | Meaning |
| --- | --- |
| `[EXACT SHA256]` | The file contents match a published sample. Do not open it. This establishes file presence only. |
| `[REVIEW]` | A suspicious indicator needs investigation. Examples include an unusual executable path, a matching task name or an archive name with an MZ header. Legitimate software can produce similar signs. |
| `[CONTEXT]` | Weak evidence such as a download source, a similar installer name in Prefetch or a connection using a listed port. |
| `[INCOMPLETE]` | A check or read failed. The summary counts all errors and displays details for the first ten. Existing findings remain visible. |
| `[none]` | That individual system check finished without a match. |

The summary shows the strongest finding and flags incomplete coverage separately. A list of up to 25 recent download candidates is included for reference. **A listed path is not automatically a finding.** No result proves a PC is clean. Do not terminate a suspicious `RuntimeBroker` process manually.

## Scope and limits

| Check | Coverage |
| --- | --- |
| Exact file matches | Readable files in scope, including `ProgramData\Windows\Microsoft` and accessible user `AppData` folders, regardless of name, extension or creation time. Hidden files are included. |
| Recent downloads | Outside `ProgramData` and `AppData`, checks ZIP, 7Z, RAR, ISO and EXE files created since December 20, 2026 at 00:00 UTC. Checks the recorded download or referral hostname and looks for an MZ header under an archive or disc image name. Download metadata may be absent. |
| Paths and activity | Installation folder, filename patterns directly under ProgramData, scheduled task names and actions, RuntimeBroker process paths, named mutexes and installer names in Prefetch. |
| Defender and registry | Current exclusions, exclusion changes in available Defender event 5007 history, and selected WinRAR and EventSystem registry entries in loaded user hives. |
| Connections | A snapshot of TCP connections, distinguishing listed addresses from port-only matches. Historical addresses may have changed owners. No probes are sent. |

The general file walk skips network drives, offline entries, reparse points such as junctions, and these folders at each drive root: `Windows`, `Program Files`, `Program Files (x86)`, `WindowsApps`, `Recovery`, `System Volume Information` and `$Recycle.Bin`. The separate Prefetch check still reads Windows Prefetch. The report counts skipped links and offline entries separately from read errors.

A later variant, removed file, missing log, unloaded profile hive, file inside an archive or additional payload can go undetected. This is a focused incident check. It cannot determine everything that happened on the PC.

## Tests

Run [the regression tests](tests/Test-VimmCheck.ps1) from the repository root in a regular, non-administrator shell. They need no external test modules.

```powershell
powershell.exe -NoProfile -File .\tests\Test-VimmCheck.ps1
```

For PowerShell 7, use `pwsh -NoProfile -File ./tests/Test-VimmCheck.ps1`. The suite uses disposable, harmless files, substitutes a test hash in memory, and simulates Windows services. It tests actual file moves, same-size nonmatches, misleading URLs, missed reads, confidence labels, report handling and normal Windows look-alikes such as `ProgramDataUpdater`.

GitHub runs the suite on Windows after every change. All 21 tests passed there on Windows PowerShell 5.1 and PowerShell 7.6.11, including the NTFS alternate-stream test, a report saved in a shared folder, and a module planted in the user's own folder.

Before the Windows path fix, 19 tests passed on Linux with each of PowerShell 7.4.22 and 7.6.11. Linux runs a symbolic-link test in place of the Windows NTFS test. No live malware was used, and these checks do not measure a real-world detection rate.

## Sources

- [Censys campaign analysis](https://censys.com/blog/agentic-offensive-framework-rom-game-mod-malware/) supplies the three size and SHA-256 pairs and the December incident details.
- [StepSecurity detection guidance](https://www.stepsecurity.io/blog/mops-stealer-detection-claude-developer-machines) and [Krakz's analysis](https://blog.krakz.fr/articles/mops/) describe related Mops variants. Some checks cover that broader family, so a match does not establish which site a file came from.

## Development and AI Disclosure

I independently researched the Vimm’s Lair attack, evaluated publicly available threat intelligence, and identified relevant indicators of compromise (IOCs). Based on my findings, I defined the detection logic, determined which system artifacts to inspect, and directed how each check should be performed. AI assisted with translating my research and technical requirements into PowerShell code.

