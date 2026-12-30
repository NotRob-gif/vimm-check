#Requires -Version 5.1
# vimm-check.ps1 - local, read-only triage for the December 2026 download incident.
# The only output file is a local report. See README.md for sources and limits.
# A matching file does not establish execution. A negative scan cannot clear a PC.

# Censys, Dec 22. Length is only a cheap filter. Each value must match in full.
# String keys avoid a mismatch between Int32 literals and FileInfo.Length (Int64).
$script:KnownFiles = @{
    '15150080' = '246359a93a19e01aa6e340a8de4aa7991a92a38b7218824d8c975a28f2cfd211'
    '13590016' = '00a2f269ee554abe0a844dbae383d1280242723b3a250c8f9c65e849c15cf3ed'
    '589824'   = '989b42a71e0c0f89a5cfe84918886491036f8edbfb54b9a461e118cc70c6f520'
}
$script:SinceUtc = ([DateTimeOffset]'2026-12-20T00:00:00Z').UtcDateTime
$script:Sites = 'vimm.net', 'myrealgames.com', 'ziperto.com', 'windows10download.com', 'ets2world.com'
$script:SkipAttributes = [IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline

function Reset-Scan {
    $script:Scan = @{
        Exact = 0; Review = 0; Context = 0; Incomplete = 0
        Inspected = 0L; Hashed = 0L; Recent = 0L; SkippedLinks = 0L
        Preview = [Collections.Generic.List[string]]::new()
        Log = [Collections.Generic.List[string]]::new()
    }
}

function Say {
    param([string]$Text = '', [string]$Color = 'Gray')
    # Keep untrusted paths, registry data and messages on a single display line.
    $line = $Text -replace '[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]', '?'
    Write-Host $line -ForegroundColor $Color
    $script:Scan.Log.Add($line)
}

function Add-Finding {
    param([ValidateSet('Exact','Review','Context','Incomplete')]$Level, [string]$Text)
    $script:Scan[$Level]++
    switch ($Level) {
        'Exact'      { Say "[EXACT SHA256] $Text" Red }
        'Review'     { Say "[REVIEW] $Text" Yellow }
        'Context'    { Say "[CONTEXT] $Text" Cyan }
        'Incomplete' {
            # Keep unreadable paths from drowning out findings on large drives.
            if ($script:Scan.Incomplete -le 10) { Say "[INCOMPLETE] $Text" Yellow }
        }
    }
}

function Invoke-Check {
    param([string]$Name, [scriptblock]$Test, [string]$Level = 'Review')
    $found = $false
    $before = $script:Scan.Incomplete
    try {
        # Emit as we go so a later failure cannot discard earlier findings.
        & $Test | ForEach-Object {
            if ($_) {
                $found = $true
                Add-Finding $Level "$Name - $_"
            }
        }
        if (-not $found -and $script:Scan.Incomplete -eq $before) { Say "[none] $Name" }
    }
    catch { Add-Finding Incomplete "$Name - $($_.Exception.Message)" }
}

function Get-DownloadOrigin {
    param([string[]]$Lines)
    foreach ($line in $Lines) {
        if ($line -notmatch '^\s*(HostUrl|ReferrerUrl)\s*=\s*(.+)$') { continue }
        $uri = $null
        if (-not [Uri]::TryCreate($Matches[2].Trim(), [UriKind]::Absolute, [ref]$uri)) { continue }
        if ($uri.Scheme -notin 'http','https') { continue }
        $server = $uri.DnsSafeHost.TrimEnd('.')
        foreach ($site in $script:Sites) {
            if ($server -eq $site -or $server.EndsWith(".$site", [StringComparison]::OrdinalIgnoreCase)) {
                return $site
            }
        }
    }
}

function Read-DownloadOrigin {
    param([string]$Path)
    # Missing download metadata is normal. Let actual read errors reach the caller.
    $zone = Get-Item -LiteralPath $Path -Stream '*' -Force -ErrorAction Stop |
        Where-Object { $_.Stream -eq 'Zone.Identifier' }
    if (-not $zone) { return }
    if ($zone.Length -gt 65536) { throw 'Zone.Identifier exceeds the 64 KiB read limit.' }
    $lines = Get-Content -LiteralPath $Path -Stream Zone.Identifier -Force -ErrorAction Stop
    Get-DownloadOrigin -Lines $lines
}

function Test-MzHeader {
    param([string]$Path)
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try { return ($stream.ReadByte() -eq 0x4D -and $stream.ReadByte() -eq 0x5A) }
    finally { $stream.Dispose() }
}

function Test-KnownFile {
    param([IO.FileInfo]$File, [string]$Expected)
    try {
        $digest = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
        if ($digest -notmatch '^[0-9a-f]{64}$' -or -not $digest) { throw 'No valid SHA-256 returned.' }
        $script:Scan.Hashed++
        if ($digest -eq $Expected) {
            Add-Finding Exact "$($File.FullName)  SHA-256 $digest"
            return $true
        }
    }
    catch { Add-Finding Incomplete "Hash read failed for $($File.FullName) - $($_.Exception.Message)" }
    return $false
}

function Test-RecentDownload {
    param([IO.FileInfo]$File)
    $script:Scan.Recent++
    if ($script:Scan.Preview.Count -lt 25) {
        $script:Scan.Preview.Add("$($File.CreationTime)  $($File.FullName)")
    }
    if ($File.Extension -in '.zip','.7z','.rar','.iso') {
        try {
            if (Test-MzHeader $File.FullName) {
                Add-Finding Review "MZ header under an archive or disc image name - $($File.FullName)"
            }
        }
        catch { Add-Finding Incomplete "Header read failed for $($File.FullName) - $($_.Exception.Message)" }
    }
    try {
        $site = Read-DownloadOrigin $File.FullName
        if ($site) { Add-Finding Context "Download or referral from $site - $($File.FullName)" }
    }
    catch { Add-Finding Incomplete "Download metadata unavailable for $($File.FullName) - $($_.Exception.Message)" }
}

function Get-LocalRoots {
    foreach ($drive in [IO.DriveInfo]::GetDrives()) {
        try {
            if ($drive.DriveType -in 'Fixed','Removable' -and $drive.IsReady) {
                $drive.RootDirectory.FullName
            }
        }
        catch { Add-Finding Incomplete "Drive discovery failed for $($drive.Name) - $($_.Exception.Message)" }
    }
}

function Invoke-FileScan {
    param([string[]]$Roots)
    if (-not $Roots) { Add-Finding Incomplete 'No ready local drives found.'; return }

    # Only skip system folders at the volume root. In particular, never prune
    # ProgramData\Windows\Microsoft just because its middle folder is "Windows".
    $skipAtRoot = 'Windows','Program Files','Program Files (x86)','System Volume Information',
                  'Recovery','WindowsApps','$Recycle.Bin'
    $pending = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
    foreach ($root in ($Roots | Select-Object -Unique)) {
        Say "Scanning $root"
        try {
            $start = [IO.DirectoryInfo]::new($root)
            if (-not $start.Exists -or ($start.Attributes -band $script:SkipAttributes)) {
                throw 'Root missing, inaccessible, offline or redirected.'
            }
            $pending.Push($start)
        }
        catch { Add-Finding Incomplete "Cannot open $root - $($_.Exception.Message)"; continue }

        while ($pending.Count) {
            $folder = $pending.Pop()
            $atRoot = $folder.FullName -eq $start.FullName
            # Evaluate paths inside this scan root. Windows test roots can themselves live under AppData.
            $relative = $folder.FullName.Substring($start.FullName.Length)
            $dataFolder = $relative -match '(^|[\\/])(ProgramData|AppData)([\\/]|$)'
            try { $items = $folder.GetFileSystemInfos() }
            catch {
                Add-Finding Incomplete "Cannot list $($folder.FullName) - $($_.Exception.Message)"
                continue
            }

            foreach ($item in $items) {
                try {
                    if ($item.Attributes -band $script:SkipAttributes) {
                        $script:Scan.SkippedLinks++
                        continue
                    }
                    if ($item -is [IO.DirectoryInfo]) {
                        if ($atRoot -and $item.Name -in $skipAtRoot) { continue }
                        $pending.Push($item)
                        continue
                    }
                    $script:Scan.Inspected++
                    # Run the exact check before any filename, date or extension filter.
                    $expected = $script:KnownFiles[[string]$item.Length]
                    if ($expected -and (Test-KnownFile -File $item -Expected $expected)) { continue }

                    if (-not $dataFolder -and $item.CreationTimeUtc -ge $script:SinceUtc -and
                        $item.Extension -in '.zip','.7z','.rar','.iso','.exe') {
                        Test-RecentDownload $item
                    }
                }
                catch { Add-Finding Incomplete "Cannot inspect $($item.FullName) - $($_.Exception.Message)" }
            }
        }
    }
}

function Get-CampaignMutex {
    foreach ($name in 'RuntimeBrokerAds', 'RuntimeBrokerAdsA', 'StealerLib', 'LoaderLib') {
        $mutex = $null
        try {
            if ([Threading.Mutex]::TryOpenExisting("Global\$name", [ref]$mutex)) {
                "Global\$name"
            }
        }
        catch { Add-Finding Incomplete "Cannot check Global\$name - $($_.Exception.Message)" }
        finally { if ($mutex) { $mutex.Dispose() } }
    }
}

function Invoke-WindowsChecks {
    param(
        [string]$DataRoot = [Environment]::GetFolderPath('CommonApplicationData'),
        [string]$System32 = [Environment]::SystemDirectory,
        [string]$Windows = [Environment]::GetFolderPath('Windows')
    )
    Say 'System indicators'

    Invoke-Check 'Possible installation folder' {
        if (-not $dataRoot) { throw 'ProgramData path unavailable.' }
        $folder = $dataRoot
        foreach ($part in 'Windows','Microsoft') {
            $folder = Join-Path $folder $part
            if (-not (Test-Path -LiteralPath $folder -PathType Container -ErrorAction Stop)) { return }
            $entry = Get-Item -LiteralPath $folder -Force -ErrorAction Stop
            if ($entry.Attributes -band $script:SkipAttributes) { throw "Offline or redirected directory $folder" }
        }
        "$folder  created $($entry.CreationTime)"
        Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop |
            ForEach-Object { "$($_.FullName)  created $($_.CreationTime)" }
    }
    Invoke-Check 'ProgramData filename pattern' {
        if (-not $dataRoot) { throw 'ProgramData path unavailable.' }
        Get-ChildItem -LiteralPath $dataRoot -File -Force -ErrorAction Stop |
            Where-Object { $_.Name -cmatch '^([a-z]{9}|svc_[0-9A-Fa-f]{8})\.exe$' } |
            ForEach-Object { "$($_.FullName)  created $($_.CreationTime)" }
    }

    # Windows also has a normal task called ProgramDataUpdater (trailing r).
    Invoke-Check 'Scheduled task name or action' {
        $normal = "$system32\RuntimeBroker.exe", '%SystemRoot%\System32\RuntimeBroker.exe', '%windir%\System32\RuntimeBroker.exe'
        foreach ($task in (Get-ScheduledTask -ErrorAction Stop)) {
            if ($task.TaskName -match '^(ProgramDataUpdate|ScheduledDef|MicrosoftUpdaterMachineCore|SvcRestartTaskWindowsLogins)A?$') {
                "$($task.TaskPath)$($task.TaskName)"
                continue
            }
            foreach ($action in $task.Actions) {
                $target = ([string]$action.Execute).Trim().Trim('"')
                if ($target -match 'RuntimeBroker' -and $target -notin $normal) {
                    "$($task.TaskPath)$($task.TaskName)  $target"
                    break
                }
            }
        }
    }

    Invoke-Check 'RuntimeBroker outside System32' {
        Get-CimInstance -ClassName Win32_Process -Filter "Name LIKE 'RuntimeBroker%'" -ErrorAction Stop |
            ForEach-Object {
                if (-not $_.ExecutablePath) {
                    Add-Finding Incomplete "Cannot read RuntimeBroker path for PID $($_.ProcessId)"
                }
                elseif ([IO.Path]::GetDirectoryName($_.ExecutablePath) -ne $system32) {
                    "PID $($_.ProcessId)  $($_.ExecutablePath)  (do not terminate the process)"
                }
            }
    }
    Invoke-Check 'Named mutex' { Get-CampaignMutex }

    $badExclusion = '\\ProgramData\\?$|\\ProgramData\\(Windows\\Microsoft|Microsoft\\Windows)\\?$|\\ProgramData\\[a-z]{9}\.exe$|\\Temp\\?$|^%TEMP%\\?$|RuntimeBroker'
    Invoke-Check 'Defender exclusion' {
        $pref = Get-MpPreference -ErrorAction Stop
        if (-not $pref) { throw 'Defender returned no preferences.' }
        @($pref.ExclusionPath) + @($pref.ExclusionProcess) | Where-Object { $_ -match $badExclusion }
    }
    Invoke-Check 'Defender exclusion history' {
        try {
            $events = Get-WinEvent -ErrorAction Stop -FilterHashtable @{
                LogName = 'Microsoft-Windows-Windows Defender/Operational'
                Id = 5007
                StartTime = $script:SinceUtc.ToLocalTime()
            }
        }
        catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
            throw
        }
        foreach ($event5007 in $events) {
            foreach ($value in $event5007.Properties.Value) {
                if ("$value" -match '\\Exclusions\\(?:Paths|Processes)\\(.+?) = ') {
                    $excluded = $Matches[1]
                    if ($excluded -match $badExclusion) { "$($event5007.TimeCreated)  $excluded" }
                }
            }
        }
    }

    Invoke-Check 'Installer name in Prefetch' {
        if (-not $windows) { throw 'Windows path unavailable.' }
        Get-ChildItem -LiteralPath (Join-Path $windows 'Prefetch') -Filter '*.pf' -File -ErrorAction Stop |
            Where-Object {
                $_.LastWriteTimeUtc -ge $script:SinceUtc -and
                $_.Name -match '^(SETUP-INSTALL?ER|INSTALLER-SETUP|SETUP-FILE)\.EXE-[0-9A-F]+\.pf$'
            } | ForEach-Object { "$($_.Name)  last modified $($_.LastWriteTime)" }
    } -Level Context

    Invoke-Check 'Registry indicator' {
        foreach ($hive in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop)) {
            try {
                $libs = "Registry::$($hive.Name)\Software\WinRAR\Libs"
                $key = "Registry::$($hive.Name)\Software\Microsoft\EventSystem"
                if (Test-Path -LiteralPath $libs -ErrorAction Stop) { $libs }
                if (Test-Path -LiteralPath $key -ErrorAction Stop) {
                    $saved = (Get-ItemProperty -LiteralPath $key -ErrorAction Stop).System
                    if ($saved) { "$key  System value present" }
                }
            }
            catch { Add-Finding Incomplete "Registry $($hive.Name) - $($_.Exception.Message)" }
        }
    }

    # Ports alone are weak evidence. Neither check contacts any of these servers.
    $servers = '192.162.199.167', '188.137.246.156', '45.91.202.47', '45.91.202.146',
               '89.105.213.118', '196.251.122.57', '145.63.134.94'
    try { $tcp = @(Get-NetTCPConnection -ErrorAction Stop) }
    catch { Add-Finding Incomplete "TCP connections - $($_.Exception.Message)"; return }
    Invoke-Check 'Listed remote IP' {
        $tcp | Where-Object { $_.RemoteAddress -in $servers } |
            ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)  PID $($_.OwningProcess)" }
    }
    Invoke-Check 'Port match only' {
        $tcp | Where-Object { $_.RemotePort -in 406,408,1488 -and $_.RemoteAddress -notin $servers } |
            ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)  PID $($_.OwningProcess)" }
    } -Level Context
}

function Write-Summary {
    $s = $script:Scan
    Say
    Say "Files inspected: $($s.Inspected) | SHA-256 computed: $($s.Hashed) | Recent download candidates: $($s.Recent)"
    Say "Reparse points or offline entries skipped: $($s.SkippedLinks)"
    if ($s.Preview.Count) {
        Say 'Recent download candidates (up to 25 paths, for reference only)'
        foreach ($line in $s.Preview) { Say "  $line" }
    }
    Say
    Say "Exact files: $($s.Exact) | Review: $($s.Review) | Context: $($s.Context) | Check errors: $($s.Incomplete)"
    if ($s.Exact) {
        Say 'RESULT: Known malware file found. Do not open it. A file match alone cannot establish execution.' Red
    }
    elseif ($s.Review) {
        Say 'RESULT: Suspicious indicators need review. They can also have benign explanations.' Yellow
    }
    elseif ($s.Context) {
        Say 'RESULT: Context only. These clues alone do not establish infection.' Cyan
    }
    elseif ($s.Incomplete) {
        Say 'RESULT: Incomplete scan. No matches in the completed checks.' Yellow
    }
    else { Say 'RESULT: No known indicators found within the scan scope.' }
    if ($s.Incomplete) {
        Say "COVERAGE: Incomplete. $($s.Incomplete) error(s). Only the first 10 errors are shown." Yellow
    }
    Say 'No result can rule out infection. Do not end suspicious RuntimeBroker processes.'
    Say 'If you ran a suspect download, disconnect the PC, secure accounts from a trusted device and plan a Windows reinstall.'
}

function New-PrivateFile {
    param([string]$Path)
    # CreateNew prevents an elevated scan from overwriting existing files or links.
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        return [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
    }
    # A report can list folders from every profile on the PC. Only this account,
    # administrators and Windows itself may open it, whatever folder it is saved in.
    $access = [Security.AccessControl.FileSecurity]::new()
    $access.SetAccessRuleProtection($true, $false)
    $account = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    foreach ($id in $account, 'S-1-5-32-544', 'S-1-5-18') {
        $sid = [Security.Principal.SecurityIdentifier]::new($id)
        $access.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
    }
    if ($PSVersionTable.PSEdition -eq 'Core') {
        $file = [IO.FileInfo]::new($Path)
        return [IO.FileSystemAclExtensions]::Create($file, 'CreateNew', 'Write', 'None', 4096, 'None', $access)
    }
    return [IO.FileStream]::new($Path, 'CreateNew', 'Write', 'None', 4096, 'None', $access)
}

function Save-ScanReport {
    param([string]$Directory)
    $path = Join-Path $Directory 'vimm-result.txt'
    if ([IO.File]::Exists($path)) {
        $path = Join-Path $Directory ("vimm-result-{0}.txt" -f (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
    }
    $output = New-PrivateFile $path
    try {
        $text = ($script:Scan.Log -join [Environment]::NewLine) + [Environment]::NewLine
        $bytes = [Text.Encoding]::UTF8.GetBytes($text)
        $output.Write($bytes, 0, $bytes.Length)
    }
    finally { $output.Dispose() }
    Write-Host "Saved to $path. Only this Windows account and administrators can open it."
    Write-Host 'Review private paths and usernames before sharing.'
}

function Use-SystemModules {
    # Windows loads some commands on first use. Take them only from folders that need
    # administrator rights to change, so a file planted in the user's own module folder
    # never runs in this elevated window.
    $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules') + [IO.Path]::PathSeparator +
        [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\Modules')
}

function Invoke-VimmCheck {
    $ErrorActionPreference = 'Stop'
    Reset-Scan
    Say "vimm-check, $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
    try { Invoke-WindowsChecks }
    catch { Add-Finding Incomplete "System checks failed - $($_.Exception.Message)" }
    Say
    Say 'Searching local drives for known file contents, including ProgramData and AppData.'
    try { Invoke-FileScan -Roots @(Get-LocalRoots) }
    catch { Add-Finding Incomplete "File scan failed - $($_.Exception.Message)" }
    Write-Summary
    try { Save-ScanReport -Directory $PSScriptRoot }
    catch { Write-Warning "Report could not be saved. Use the results above. $($_.Exception.Message)" }
}

# Dot-sourcing loads functions for isolated tests without starting a scan.
if ($MyInvocation.InvocationName -ne '.') {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        Write-Host 'This scanner requires Windows.' -ForegroundColor Yellow
        exit 1
    }
    Use-SystemModules
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Host 'Open PowerShell with "Run as administrator" and run this script again.' -ForegroundColor Yellow
        exit 1
    }
    Invoke-VimmCheck
}
