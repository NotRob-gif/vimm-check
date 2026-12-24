# vimm-check.ps1
# Looks for known traces of the malware (a MopsStealer variant) that hacked download
# sites served on Dec 21-22, 2026: Vimm's Lair, Ziperto, MyRealGames, Windows10Download
# and ETS2World.
#
# A clean result means none of the known traces are here. It is not proof. If you ran a
# download from one of those sites in that window, treat the PC as infected anyway.
#
# It does not delete, change or upload anything. The only thing it writes is
# vimm-result.txt, a copy of what you see on screen, saved next to this script.
#
# Run it from PowerShell opened with "Run as administrator":
#   powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\vimm-check.ps1"
#
# Indicators come from the public write-ups by Censys, StepSecurity and Krakz,
# as of Dec 23, 2026.

# The break-ins started late on Dec 20 and the first bad file went out Dec 21, 13:56 UTC.
# Starting a little early costs nothing and covers all five sites.
$since = ([datetime]'2026-12-20T00:00:00Z').ToLocalTime()

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Host 'Open PowerShell with "Run as administrator" and run this again.' -ForegroundColor Yellow
    Write-Host 'Without admin rights some checks look clean when they are not.'
    exit 1
}

$script:infected = 0
$script:badFiles = 0
$script:unknown = 0
$script:recent = New-Object 'System.Collections.Generic.List[string]'
$script:log = New-Object 'System.Collections.Generic.List[string]'

# Prints a line and keeps a copy for vimm-result.txt
function Say {
    param([string]$Text = '', [string]$Color = 'Gray')
    Write-Host $Text -ForegroundColor $Color
    $script:log.Add($Text)
}

function Check {
    param([string]$Name, [scriptblock]$Test, [switch]$FileOnly)
    try {
        $found = @(& $Test | Where-Object { $_ })
    }
    catch {
        Say "[ ?? ] $Name" Yellow
        Say "       could not check: $($_.Exception.Message)"
        $script:unknown++
        return
    }
    if ($found.Count -eq 0) {
        Say "[ ok ] $Name" Green
        return
    }
    Say "[ HIT] $Name" Red
    foreach ($line in $found) { Say "       $line" }
    if ($FileOnly) { $script:badFiles++ } else { $script:infected++ }
}

Say "vimm-check, $(Get-Date)"
Say
Say 'Did it run on this PC?'

# The real RuntimeBroker.exe lives in C:\Windows\System32. This folder should not exist,
# and it can stay behind empty if an antivirus already removed the file inside it.
Check 'Malware install folder' {
    $folder = 'C:\ProgramData\Windows\Microsoft'
    if (Test-Path -LiteralPath $folder) {
        "$folder  created $((Get-Item -LiteralPath $folder -Force).CreationTime)"
        Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue |
            ForEach-Object { "$($_.FullName)  created $($_.CreationTime)" }
    }
}

# The loader first writes nine random lowercase letters + .exe. Add-ons land as svc_ + 8 hex digits.
Check 'Dropped files in C:\ProgramData' {
    Get-ChildItem -LiteralPath 'C:\ProgramData' -Force -ErrorAction Stop |
        Where-Object { $_.Name -cmatch '^([a-z]{9}|svc_[0-9A-Fa-f]{8})\.exe$' } |
        ForEach-Object { "$($_.FullName)  created $($_.CreationTime)" }
}

# Exact names on purpose: Windows has a real task called ProgramDataUpdater (with an r).
Check 'Malware startup tasks' {
    Get-ScheduledTask -ErrorAction Stop |
        Where-Object {
            ($_.TaskName -match '^(ProgramDataUpdate|ScheduledDef|MicrosoftUpdaterMachineCore|SvcRestartTaskWindowsLogins)A?$') -or
            ($_.Actions.Execute -match 'RuntimeBroker')
        } |
        ForEach-Object { "$($_.TaskPath)$($_.TaskName)" }
}

Check 'Fake RuntimeBroker running right now' {
    Get-CimInstance -ClassName Win32_Process -Filter "Name LIKE 'RuntimeBroker%'" -ErrorAction Stop |
        Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -notlike "$env:windir\System32\*") } |
        ForEach-Object { "PID $($_.ProcessId)  $($_.ExecutablePath)  (do not end it, that crashes Windows)" }
}

# Named locks the malware holds while it is running, whatever its file is called.
Check 'Malware active in memory' {
    foreach ($name in 'RuntimeBrokerAds', 'RuntimeBrokerAdsA', 'StealerLib', 'LoaderLib') {
        $mutex = $null
        try {
            if ([Threading.Mutex]::TryOpenExisting("Global\$name", [ref]$mutex)) {
                "Global\$name"
                $mutex.Dispose()
            }
        }
        catch [UnauthorizedAccessException] { "Global\$name" }
    }
}

# Only the exclusions this malware adds, so your own unrelated ones are not flagged.
$badExclusion = '\\ProgramData\\?$|\\ProgramData\\(Windows\\Microsoft|Microsoft\\Windows)\\?$|\\ProgramData\\[a-z]{9}\.exe$|\\Temp\\?$|^%TEMP%\\?$|RuntimeBroker'

Check 'Defender told to ignore ProgramData or Temp' {
    $pref = Get-MpPreference -ErrorAction Stop
    @($pref.ExclusionPath) + @($pref.ExclusionProcess) | Where-Object { $_ -match $badExclusion }
}

# Defender logs every exclusion change, so this shows up even if the exclusion was removed later.
Check 'Defender log: those exclusions added or removed since Dec 20' {
    try {
        $events = Get-WinEvent -ErrorAction Stop -FilterHashtable @{
            LogName   = 'Microsoft-Windows-Windows Defender/Operational'
            Id        = 5007
            StartTime = $since
        }
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
        throw
    }
    # Reads the raw fields, not the message text, so it works in any Windows language.
    foreach ($event5007 in $events) {
        foreach ($value in $event5007.Properties.Value) {
            if ("$value" -match '\\Exclusions\\(?:Paths|Processes)\\(.+?) = ') {
                $excluded = $Matches[1]
                if ($excluded -match $badExclusion) { "$($event5007.TimeCreated)  $excluded" }
            }
        }
    }
}

# Windows keeps a Prefetch entry for programs that ran, even after the file is deleted.
Check 'Fake installer was run (Prefetch)' {
    Get-ChildItem -LiteralPath "$env:windir\Prefetch" -Filter '*.pf' -ErrorAction Stop |
        Where-Object { ($_.LastWriteTime -ge $since) -and ($_.Name -match '^(SETUP-INSTALL?ER|INSTALLER-SETUP|SETUP-FILE)') } |
        ForEach-Object { "$($_.Name)  last run $($_.LastWriteTime)" }
}

Check 'Malware data in the registry' {
    Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object {
        $hive = $_.Name
        if (Test-Path -LiteralPath "Registry::$hive\Software\WinRAR\Libs") { "$hive\Software\WinRAR\Libs" }
        $saved = (Get-ItemProperty -LiteralPath "Registry::$hive\Software\Microsoft\EventSystem" -ErrorAction SilentlyContinue).System
        if ($saved) { "$hive\Software\Microsoft\EventSystem  System = $saved" }
    }
}

Check 'Live connections to its servers' {
    $servers = '192.162.199.167', '188.137.246.156', '45.91.202.47', '45.91.202.146', '89.105.213.118', '196.251.122.57', '145.63.134.94'
    Get-NetTCPConnection -ErrorAction Stop |
        Where-Object { ($_.RemotePort -in 406, 408, 1488) -or ($_.RemoteAddress -in $servers) } |
        ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)  PID $($_.OwningProcess)" }
}

# True when a file starts with MZ, the signature of a Windows program.
function Test-IsProgram {
    param([string]$Path)
    try { $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite') } catch { return $false }
    try { return (($stream.ReadByte() -eq 0x4D) -and ($stream.ReadByte() -eq 0x5A)) }
    finally { $stream.Dispose() }
}

# Walks folders and returns zips, disc images and programs created since the attack began.
function Get-RecentFile {
    param([string[]]$Roots, [string[]]$Skip)
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $todo = [System.Collections.Generic.Stack[string]]::new()
    foreach ($root in $Roots) { $todo.Push($root) }
    while ($todo.Count -gt 0) {
        $folder = $todo.Pop()
        if (-not $seen.Add($folder)) { continue }
        $items = @()
        try { $items = [IO.DirectoryInfo]::new($folder).GetFileSystemInfos() } catch { }
        foreach ($item in $items) {
            if ($item -is [IO.DirectoryInfo]) {
                $isLink = ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.LinkType
                if ((-not $isLink) -and ($item.Name -notin $Skip)) { $todo.Push($item.FullName) }
            }
            elseif (($item.CreationTime -ge $since) -and ($item.Extension -match '^\.(zip|7z|rar|iso|exe)$')) {
                $item
            }
        }
    }
}

Say
Say 'Is there a bad download sitting on disk? (scanning all drives, can take a few minutes)'

$shell = New-Object -ComObject Shell.Application
$roots = @([IO.DriveInfo]::GetDrives() |
    Where-Object { $_.IsReady -and ("$($_.DriveType)" -in 'Fixed', 'Removable') } |
    ForEach-Object { $_.RootDirectory.FullName })
$roots += @('shell:Downloads', 'shell:Desktop' | ForEach-Object { $shell.NameSpace("$_").Self.Path } | Where-Object { $_ })
$skipFolders = 'Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'AppData', 'System Volume Information', 'Recovery', 'WindowsApps'
Say "       looking in: $($roots -join '  ')"

$knownSizes = 15150080, 13590016, 589824
$knownHashes = '246359a93a19e01aa6e340a8de4aa7991a92a38b7218824d8c975a28f2cfd211',
               '00a2f269ee554abe0a844dbae383d1280242723b3a250c8f9c65e849c15cf3ed',
               '989b42a71e0c0f89a5cfe84918886491036f8edbfb54b9a461e118cc70c6f520'

Check 'Files from the hacked sites, or .exe files posing as zips' -FileOnly {
    Get-RecentFile -Roots $roots -Skip $skipFolders |
        ForEach-Object {
            $file = $_
            $script:recent.Add("$($file.CreationTime)  $($file.FullName)")
            # Windows notes the site a file was downloaded from. Not every file or drive has this.
            $zone = @()
            try { $zone = @(Get-Content -LiteralPath $file.FullName -Stream Zone.Identifier -ErrorAction Stop) } catch { }
            $origin = $zone -match 'vimm\.net|myrealgames|ziperto|windows10download|ets2world'
            if (($file.Length -in $knownSizes) -and ((Get-FileHash -LiteralPath $file.FullName -ErrorAction SilentlyContinue).Hash -in $knownHashes)) {
                "KNOWN MALWARE: $($file.FullName)"
            }
            elseif (($file.Extension -match '^\.(zip|7z|rar|iso)$') -and (Test-IsProgram $file.FullName)) {
                "REALLY AN .EXE: $($file.FullName)"
            }
            elseif ($origin) {
                "FROM A HACKED SITE: $($file.FullName)"
            }
        }
}

Say "       recent zips, disc images and programs checked: $($script:recent.Count)"
foreach ($line in ($script:recent | Select-Object -First 25)) { Say "         $line" }
if ($script:recent.Count -gt 25) { Say "         and $($script:recent.Count - 25) more" }

Say
if ($script:infected) {
    Say 'RESULT: signs that it ran on this PC.' Red
    Say 'Take it offline, change passwords from a different device, back up your files, reinstall Windows.'
}
elseif ($script:badFiles) {
    Say 'RESULT: suspect files on disk, but no sign that any of them ran.' Yellow
    Say 'Delete them without opening them.'
}
else {
    Say 'RESULT: no known traces found.' Green
    Say 'If you ran a download from one of the hacked sites on Dec 21 or 22, reinstall Windows anyway.'
}
if ($script:unknown) {
    Say "$($script:unknown) check(s) could not run, see the [ ?? ] lines above." Yellow
}

if ($PSScriptRoot) {
    $resultFile = Join-Path $PSScriptRoot 'vimm-result.txt'
    $script:log | Set-Content -LiteralPath $resultFile -Encoding UTF8
    Write-Host ''
    Write-Host "Saved to $resultFile"
}
