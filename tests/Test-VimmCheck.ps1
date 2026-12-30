#Requires -Version 5.1
# Run without elevation. No Pester, downloads, Defender changes or live scans.
$ErrorActionPreference = 'Stop'
$source = Join-Path (Split-Path $PSScriptRoot -Parent) 'vimm-check.ps1'
. $source
$script:Passed = 0
$script:Skipped = 0

function Assert-Equal {
    param($Actual, $Expected, [string]$Reason)
    if ($Actual -ne $Expected) { throw "$Reason - expected '$Expected', got '$Actual'" }
}
function Assert-Log {
    param([string]$Pattern)
    if (-not ($script:Scan.Log -match $Pattern)) { throw "No report line matched $Pattern" }
}
function Test-Case {
    param([string]$Name, [scriptblock]$Body)
    Reset-Scan
    try {
        & $Body 6>$null
        $script:Passed++
        Write-Host "PASS  $Name"
    }
    catch { throw "FAIL  $Name - $($_.Exception.Message) at $($_.InvocationInfo.PositionMessage)" }
}
function New-Fixture {
    param([string]$Relative, [string]$Text)
    $path = Join-Path $tmp $Relative
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    [IO.File]::WriteAllText($path, $Text, [Text.Encoding]::ASCII)
    return [IO.FileInfo]::new($path)
}
function Use-FixtureHash {
    param([IO.FileInfo]$File)
    $script:KnownFiles = @{ ([string]$File.Length) = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
}
function Test-HostSnapshot {
    param([bool]$WithIndicators)
    # Do not touch actual hives, processes, services, tasks or connections.
    function Get-ScheduledTask {
        [pscustomobject]@{ TaskPath='\'; TaskName='ProgramDataUpdater'; Actions=@() }
        [pscustomobject]@{ TaskPath='\'; TaskName='System job'; Actions=@(
            [pscustomobject]@{ Execute='%SystemRoot%\System32\RuntimeBroker.exe' },
            [pscustomobject]@{ Execute='Other.exe' }
        ) }
        if ($WithIndicators) {
            [pscustomobject]@{ TaskPath='\'; TaskName='ProgramDataUpdate'; Actions=@() }
            [pscustomobject]@{ TaskPath='\'; TaskName='ScheduledDefA'; Actions=@() }
            [pscustomobject]@{ TaskPath='\'; TaskName='Other job'; Actions=@(
                [pscustomobject]@{ Execute='C:\ProgramData\Windows\Microsoft\RuntimeBrokerA.exe' }
            ) }
        }
    }
    function Get-CimInstance {
        [pscustomobject]@{ ProcessId=7; ExecutablePath=(Join-Path $system 'RuntimeBroker.exe') }
        if ($WithIndicators) {
            [pscustomobject]@{ ProcessId=8; ExecutablePath=(Join-Path $data 'RuntimeBroker.exe') }
        }
    }
    function Get-CampaignMutex { if ($WithIndicators) { 'Global\RuntimeBrokerAds' } }
    function Get-MpPreference {
        $paths = @('C:\Unrelated')
        if ($WithIndicators) { $paths += 'C:\ProgramData\' }
        [pscustomobject]@{ ExclusionPath=$paths; ExclusionProcess=@() }
    }
    function Get-WinEvent {
        if ($WithIndicators) {
            [pscustomobject]@{ TimeCreated='test'; Properties=@(
                [pscustomobject]@{ Value='HKLM\Software\Example\Exclusions\Paths\C:\Temp = 0x0' }
            ) }
        }
    }
    function Get-NetTCPConnection {
        [pscustomobject]@{ RemoteAddress='192.0.2.1'; RemotePort=443; OwningProcess=9 }
        if ($WithIndicators) {
            [pscustomobject]@{ RemoteAddress='192.0.2.2'; RemotePort=406; OwningProcess=10 }
            [pscustomobject]@{ RemoteAddress='192.162.199.167'; RemotePort=406; OwningProcess=11 }
        }
    }
    function Get-ChildItem {
        param($LiteralPath, $Filter, [switch]$File, [switch]$Force)
        if ($LiteralPath -eq 'Registry::HKEY_USERS') {
            [pscustomobject]@{ Name='HKEY_USERS\Mock' }
        }
        elseif ($LiteralPath -like '*Prefetch') {
            [pscustomobject]@{ Name='SETUP-FILE-OTHER.EXE-99999999.pf'; LastWriteTimeUtc=$script:SinceUtc }
            if ($WithIndicators) {
                [pscustomobject]@{ Name='SETUP-INSTALER.EXE-ABC12345.pf'; LastWriteTimeUtc=$script:SinceUtc }
            }
        }
        elseif ($LiteralPath -eq $data) {
            [pscustomobject]@{ Name='abcdefgh.exe'; FullName='unrelated' }
            if ($WithIndicators) {
                [pscustomobject]@{ Name='abcdefghi.exe'; FullName='abcdefghi.exe' }
                [pscustomobject]@{ Name='svc_1234abCD.exe'; FullName='svc_1234abCD.exe' }
            }
        }
    }
    function Test-Path { param($LiteralPath) return $WithIndicators }
    function Get-Item { [pscustomobject]@{ CreationTime='fixture' } }
    function Get-ItemProperty { [pscustomobject]@{ System='private-value' } }
    $data = Join-Path $tmp 'MockData'
    $system = Join-Path $tmp 'MockSystem'
    Invoke-WindowsChecks -DataRoot $data -System32 $system -Windows $tmp
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('vimm-check-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($tmp)
$originalFiles = $script:KnownFiles
$originalCutoff = $script:SinceUtc
try {
    Test-Case 'Production indicators and UTC cutoff are intact' {
        Assert-Equal $script:KnownFiles.Count 3 'Published size and digest pairs'
        foreach ($size in '15150080','13590016','589824') {
            Assert-Equal ($script:KnownFiles[$size] -cmatch '^[a-f0-9]{64}$') $true "Digest for $size"
        }
        Assert-Equal $script:SinceUtc.Kind 'Utc' 'UTC cutoff'
        Assert-Equal ($script:SinceUtc.ToString('yyyy-MM-dd HH:mm:ss')) '2026-12-20 00:00:00' 'Cutoff date'
    }

    Test-Case 'Renames, arbitrary extensions and old files survive filtering' {
        $sample = New-Fixture 'disk/ProgramData/Windows/Microsoft/[sample].dat' 'harmless fixture'
        Use-FixtureHash $sample
        $script:SinceUtc = [datetime]::MaxValue
        [void](New-Fixture 'disk/Users/A/AppData/Local/sub/unnamed' 'harmless fixture')
        [void](New-Fixture 'disk/Downloads/a.game' 'harmless fixture')
        [void](New-Fixture 'disk/Downloads/other.zip' 'harmless fixture')
        [void](New-Fixture 'disk/Windows/ignored.exe' 'harmless fixture')
        [void](New-Fixture 'disk/Program Files/ignored.exe' 'harmless fixture')
        [void](New-Fixture 'disk/ProgramData/same-size.exe' 'harmless fixturf')
        [void](New-Fixture 'disk/ProgramData/short' 'short')
        $drive = Join-Path $tmp 'disk'
        Invoke-FileScan -Roots @($drive,$drive)
        Assert-Equal $script:Scan.Inspected 6 'Scope and duplicate roots'
        Assert-Equal $script:Scan.Hashed 5 'Only matching sizes need hashing'
        Assert-Equal $script:Scan.Exact 4 'Digest matches'
        Assert-Equal $script:Scan.Incomplete 0 'File errors'
        Assert-Equal $script:Scan.Recent 0 'Future date prevents recent candidates'
        Assert-Log 'EXACT SHA256.*Microsoft.*\[sample\]\.dat'
        Assert-Log 'EXACT SHA256.*AppData.*unnamed'
        Assert-Log 'EXACT SHA256.*a\.game'
        Assert-Log 'EXACT SHA256.*other\.zip'
        Assert-Equal ([IO.File]::ReadAllText($sample.FullName)) 'harmless fixture' 'No changes to input'
        Write-Summary
        Assert-Log 'RESULT: Known malware file found.*alone cannot establish execution'
    }
    Test-Case 'The same file is recognized before and after a rename and move' {
        $first = New-Fixture 'rename/game.zip' 'harmless fixture'
        $drive = $first.DirectoryName
        Invoke-FileScan -Roots @($drive)
        Assert-Equal $script:Scan.Exact 1 'Original path'
        $folder = [IO.Directory]::CreateDirectory((Join-Path $drive 'ProgramData/Windows/Microsoft'))
        [IO.File]::Move($first.FullName, (Join-Path $folder.FullName 'renamed.bin'))
        Reset-Scan
        Invoke-FileScan -Roots @($drive)
        Assert-Equal $script:Scan.Exact 1 'Moved file'
        Assert-Log 'EXACT SHA256.*renamed\.bin'
        Assert-Equal $script:Scan.Incomplete 0 'Read errors'
    }
    $script:SinceUtc = [datetime]::MinValue
    Test-Case 'A random filename or file size alone does not prove a match' {
        $file = New-Fixture 'different/ProgramData/abcdefghi.exe' 'harmless fixturf'
        Invoke-FileScan -Roots @(Join-Path $tmp 'different')
        Assert-Equal $script:Scan.Hashed 1 'Same length'
        Assert-Equal $script:Scan.Exact 0 'Different digest'
        Assert-Equal $script:Scan.Incomplete 0 'No errors'
        Write-Summary
        Assert-Log 'RESULT: No known indicators found within the scan scope'
    }
    Test-Case 'A hash failure cannot erase another hit or hide incomplete coverage' {
        $file = New-Fixture 'disappeared' 'harmless fixture'
        [IO.File]::Delete($file.FullName)
        [void](Test-KnownFile $file $script:KnownFiles['16'])
        Invoke-FileScan -Roots @(Join-Path $tmp 'disk')
        Write-Summary
        Assert-Equal $script:Scan.Exact 4 'Other hits survive'
        Assert-Equal $script:Scan.Incomplete 1 'Hash read error'
        Assert-Log 'RESULT: Known malware'
        Assert-Log 'COVERAGE: Incomplete'
    }
    Test-Case 'An inaccessible root and no roots both report incomplete' {
        Invoke-FileScan -Roots @(Join-Path $tmp 'missing')
        Invoke-FileScan -Roots @()
        Write-Summary
        Assert-Equal $script:Scan.Incomplete 2 'Root errors'
        Assert-Log 'RESULT: Incomplete scan'
    }
    Test-Case 'Source checks match hosts and subdomains only' {
        foreach ($domain in $script:Sites) {
            Assert-Equal (Get-DownloadOrigin @("HostUrl=https://$domain/a")) $domain 'HostUrl exact'
            Assert-Equal (Get-DownloadOrigin @("ReferrerUrl=https://cdn.$domain/game")) $domain 'Referrer subdomain'
        }
        Assert-Equal (Get-DownloadOrigin @('HostUrl=https://VIMM.NET.:443/')) 'vimm.net' 'Case and dot'
        foreach ($url in 'https://notvimm.net/a','https://vimm.net.example.org','https://vimm.net@example.org/',
                         'https://example.org/?q=ziperto.com','https://example.org/vimm.net','file://vimm.net/a','bad input') {
            Assert-Equal (Get-DownloadOrigin @("HostUrl=$url")) $null "Reject $url"
        }
        Assert-Equal (Get-DownloadOrigin @('Comment=https://vimm.net')) $null 'Ignore unrelated fields'
    }
    Test-Case 'Archive headers and source clues stay distinct, including same-size misses' {
        function Read-DownloadOrigin { return 'vimm.net' }
        # A Windows temp directory often lives under AppData. Only paths below the test root count.
        [void](New-Fixture 'AppData/archives/first.ZIP' 'MZrmless fixture')
        [void](New-Fixture 'AppData/archives/second.7z' 'PK')
        [void](New-Fixture 'AppData/archives/short.iso' 'M')
        [void](New-Fixture 'AppData/archives/known.rar' 'harmless fixture')
        [void](New-Fixture 'AppData/archives/ProgramData/ignored.zip' 'MZ')
        [void](New-Fixture 'AppData/archives/Users/A/AppData/ignored.zip' 'MZ')
        Invoke-FileScan -Roots @(Join-Path $tmp 'AppData/archives')
        Assert-Equal $script:Scan.Recent 3 'Exclude only data folders within the scan root'
        Assert-Equal $script:Scan.Exact 1 'Exact file'
        Assert-Equal $script:Scan.Hashed 2 'Two candidates'
        Assert-Equal $script:Scan.Review 1 'MZ only'
        Assert-Equal $script:Scan.Context 3 'Three non-exact referrals'
        Assert-Equal $script:Scan.Incomplete 0 'No missing checks'
    }
    Test-Case 'Only 25 path examples are retained' {
        function Read-DownloadOrigin { return }
        foreach ($i in 1..30) { [void](New-Fixture "preview/file$i.exe" 'plain text') }
        Invoke-FileScan -Roots @(Join-Path $tmp 'preview')
        Assert-Equal $script:Scan.Recent 30 'All files counted'
        Assert-Equal $script:Scan.Preview.Count 25 'Bounded preview'
        Assert-Equal $script:Scan.Incomplete 0 'No errors'
    }
    Test-Case 'A failed Windows check retains evidence received earlier' {
        Invoke-Check 'Partial' { 'clue'; throw 'unavailable' }
        Assert-Equal $script:Scan.Review 1 'Prior clue'
        Assert-Equal $script:Scan.Incomplete 1 'Check failure'
        Write-Summary
        Assert-Log 'RESULT: Suspicious indicators'
        Assert-Log 'COVERAGE: Incomplete'
    }
    Test-Case 'An unavailable check cannot be labelled clean' {
        Invoke-Check 'Defender' { throw 'unavailable' }
        Write-Summary
        Assert-Log 'INCOMPLETE.*Defender'
        Assert-Log 'RESULT: Incomplete scan'
        Assert-Equal @($script:Scan.Log -match '^\[none\]').Count 0 'No clean label'
    }
    Test-Case 'Context alone cannot trigger an infection verdict' {
        Invoke-Check 'Port match only' { 'test connection' } -Level Context
        Write-Summary
        Assert-Log 'RESULT: Context only'
        Assert-Equal $script:Scan.Review 0 'No stronger finding'
        Assert-Equal $script:Scan.Exact 0 'No exact finding'
    }
    Test-Case 'Windows stand-ins accept legitimate look-alikes' {
        Test-HostSnapshot $false
        Assert-Equal $script:Scan.Incomplete 0 'No collector errors'
        Assert-Equal $script:Scan.Review 0 'No review flags'
        Assert-Equal $script:Scan.Context 0 'No context flags'
        Assert-Equal $script:Scan.Exact 0 'No exact flags'
    }
    Test-Case 'Windows stand-ins separate indicators from context' {
        Test-HostSnapshot $true
        Assert-Equal $script:Scan.Incomplete 0 'No collector errors'
        Assert-Equal $script:Scan.Exact 0 'No host-only exact verdict'
        Assert-Equal $script:Scan.Context 2 'Port only and Prefetch'
        foreach ($label in 'installation folder','abcdefghi','svc_1234abCD','ProgramDataUpdate$','ScheduledDefA',
                    'Other job','PID 8','RuntimeBrokerAds','Defender exclusion -','exclusion history',
                    'WinRAR','System value present','Listed remote IP','Port match only','Installer name in Prefetch') {
            Assert-Log "^\[(REVIEW|CONTEXT)\].*$label"
        }
        Assert-Equal @($script:Scan.Log -match 'private-value|ProgramDataUpdater|PID 7|System job').Count 0 'No benign items or raw registry data'
    }
    Test-Case 'Missing metadata is normal, actual metadata errors are counted' {
        function Get-Item { [pscustomobject]@{ Stream=':$DATA'; Length=0 } }
        $f = New-Fixture 'ordinary.exe' 'text'
        Test-RecentDownload $f
        Assert-Equal $script:Scan.Incomplete 0 'Missing alternate stream'
        function Get-Item { throw 'Access denied' }
        Test-RecentDownload $f
        Assert-Equal $script:Scan.Incomplete 1 'Metadata access denied'
    }
    Test-Case 'Failed header reads preserve independent source information' {
        function Read-DownloadOrigin { 'vimm.net' }
        $gone = New-Fixture 'absent.zip' 'PK'
        [IO.File]::Delete($gone.FullName)
        Test-RecentDownload $gone
        Assert-Equal $script:Scan.Context 1 'Source checked'
        Assert-Equal $script:Scan.Incomplete 1 'Header failure'
        Assert-Equal $script:Scan.Review 0 'No MZ match'
    }
    Test-Case 'The scan entry point reports host, file and coverage results together' {
        function Get-LocalRoots { Join-Path $tmp 'rename' }
        function Invoke-WindowsChecks {
            Invoke-Check 'Named mutex' { 'Global\RuntimeBrokerAds' }
            throw 'Simulated collector failure'
        }
        function Save-ScanReport { param($Directory) $script:SummarySaved = $true }
        $script:SummarySaved = $false
        Invoke-VimmCheck
        Assert-Equal $script:SummarySaved $true 'Report delivery'
        Assert-Equal $script:Scan.Exact 1 'File evidence'
        Assert-Equal $script:Scan.Incomplete 1 'Host failure'
        Assert-Log 'REVIEW.*RuntimeBrokerAds'
        Assert-Log 'RESULT: Known malware'
        Assert-Log 'COVERAGE: Incomplete'
    }
    Test-Case 'A pre-existing report survives, and paths cannot inject result lines' {
        $file = New-Fixture 'reports/vimm-result.txt' 'keep me'
        Add-Finding Context ("name" + [char]10 + '[EXACT SHA256] forged')
        Save-ScanReport $file.DirectoryName
        Assert-Equal ([IO.File]::ReadAllText($file.FullName)) 'keep me' 'Preserve stored results'
        $created = @([IO.Directory]::GetFiles($file.DirectoryName, 'vimm-result-*.txt'))
        Assert-Equal $created.Count 1 'One new report'
        Assert-Equal ([IO.File]::ReadAllLines($created[0]).Length) 1 'One line only'
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $ads = New-Fixture 'streams/test.zip' 'PK'
        if ([IO.DriveInfo]::new($ads.Directory.Root.FullName).DriveFormat -eq 'NTFS') {
            Test-Case 'Windows NTFS metadata round trip' {
                Assert-Equal (Read-DownloadOrigin $ads.FullName) $null 'No stream'
                Set-Content -LiteralPath $ads.FullName -Stream Zone.Identifier -Value @('[ZoneTransfer]','HostUrl=https://cdn.vimm.net/game.zip')
                Assert-Equal (Read-DownloadOrigin $ads.FullName) 'vimm.net' 'Real stream'
            }
        }
        else { $script:Skipped++; Write-Host 'SKIP  Windows NTFS metadata (temp drive is not NTFS)' }
        Test-Case 'A report saved in a shared folder stays private' {
            $sidType = [Security.Principal.SecurityIdentifier]
            $shared = (New-Fixture 'shared/before.txt' 'text').DirectoryName
            & icacls.exe $shared /grant '*S-1-1-0:(OI)(CI)(R)' | Out-Null
            $plain = New-Fixture 'shared/plain.txt' 'text'
            $open = @((Get-Acl -LiteralPath $plain.FullName).GetAccessRules($true, $true, $sidType).IdentityReference.Value)
            Assert-Equal ($open -contains 'S-1-1-0') $true 'Everyone can open an ordinary file here'

            Add-Finding Context 'private path'
            Save-ScanReport $shared
            $report = Join-Path $shared 'vimm-result.txt'
            $acl = Get-Acl -LiteralPath $report
            $mine = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            $others = @($acl.GetAccessRules($true, $true, $sidType).IdentityReference.Value |
                Where-Object { $_ -notin $mine, 'S-1-5-32-544', 'S-1-5-18' })
            Assert-Equal $others.Count 0 'Nobody else can open the report'
            Assert-Equal $acl.AreAccessRulesProtected $true 'Folder access is not inherited'
            Assert-Equal ([IO.File]::ReadAllText($report).Trim()) '[CONTEXT] private path' 'This account can read it'
        }
        Test-Case 'Commands never load from a folder the user can change' {
            $before = $env:PSModulePath
            $planted = New-Fixture 'modules/PlantedCheck/PlantedCheck.psm1' 'function Get-PlantedCheck { 1 }'
            try {
                $env:PSModulePath = $planted.Directory.Parent.FullName + ';' + $before
                Assert-Equal @(Get-Module -ListAvailable PlantedCheck).Count 1 'Module is visible before'
                Use-SystemModules
                Assert-Equal @(Get-Module -ListAvailable PlantedCheck).Count 0 'Module is out of reach after'
                foreach ($name in 'Get-ScheduledTask','Get-NetTCPConnection','Get-CimInstance','Get-WinEvent') {
                    Assert-Equal ([bool](Get-Command $name -ErrorAction SilentlyContinue)) $true "$name still loads"
                }
            }
            finally { $env:PSModulePath = $before }
        }
    }
    else {
        $script:Skipped++
        Write-Host 'SKIP  Windows NTFS metadata (requires Windows)'
        Test-Case 'Filesystem links cannot pull an external file into the scan' {
            $outside = New-Fixture 'outside.dat' 'harmless fixture'
            [void][IO.Directory]::CreateDirectory((Join-Path $tmp 'links'))
            [void](New-Item -ItemType SymbolicLink -Path (Join-Path $tmp 'links/link') -Target $outside.FullName)
            Invoke-FileScan -Roots @(Join-Path $tmp 'links')
            Assert-Equal $script:Scan.SkippedLinks 1 'Link skipped'
            Assert-Equal $script:Scan.Hashed 0 'Target not opened'
        }
    }
}
finally {
    $script:KnownFiles = $originalFiles
    $script:SinceUtc = $originalCutoff
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
Write-Host "$script:Passed passed, $script:Skipped skipped on PowerShell $($PSVersionTable.PSVersion)"
