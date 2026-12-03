#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Riposte.ps1 - Tactical Threat Hunting & Triage Toolkit
.DESCRIPTION
    100% CLI-native PowerShell toolkit for SOC triage and threat hunting.
    Optimized to prevent console hangs, support multi-line pasting, and handle wildcards.
.NOTES
    To pull directly from GitHub onto a device (e.g. via ConnectWise Backstage):

    Invoke-WebRequest -Uri "https://raw.githubusercontent.com/JOkeyWalker/Riposte/refs/heads/main/Riposte.ps1" -OutFile "Riposte.ps1"
    powershell -ExecutionPolicy Bypass -File "Riposte.ps1"
#>

$ErrorActionPreference = "SilentlyContinue"

# Clear paste debris immediately on execution
Clear-Host
Write-Host "[*] Loading Riposte..." -ForegroundColor DarkGray

# Ensure HKEY_USERS is mapped as a PSDrive for registry scanning
if (-not (Get-PSDrive HKU -ErrorAction SilentlyContinue)) {
    New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS | Out-Null
}

function Show-Banner {
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "  [ Riposte ] - TACTICAL THREAT HUNTING & TRIAGE TOOLKIT       " -ForegroundColor Cyan
    Write-Host "  Contre-attaque. Traque. Neutralise." -ForegroundColor DarkGray
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "  " -NoNewline; Write-Host "Target OS : " -NoNewline -ForegroundColor Yellow; Write-Host "$((Get-CimInstance Win32_OperatingSystem).Caption)" -ForegroundColor DarkGray
    $currentUser = "$env:USERDOMAIN\$env:USERNAME"
    $userLabel = if ($env:USERNAME -match '\$$') { "Device    : " } else { "User      : " }
    Write-Host "  " -NoNewline; Write-Host $userLabel -NoNewline -ForegroundColor Yellow; Write-Host $currentUser -ForegroundColor DarkGray
    Write-Host "  " -NoNewline; Write-Host "Time      : " -NoNewline -ForegroundColor Yellow; Write-Host "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor DarkGray
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host ""
}

function Pause {
    Write-Host "`n[+] Press ENTER to continue..." -ForegroundColor Gray
    # Use a short timeout - in Backstage/RTR shells Read-Host can block unexpectedly
    $null = Read-Host
}

function Repair-Input {
    param([string]$raw)
    # Process backspace characters that remote shells pass as literals
    # Simulates what a real terminal would do when backspace is pressed
    if (-not $raw) { return $raw }
    $chars = [System.Collections.Generic.List[char]]::new()
    foreach ($c in $raw.ToCharArray()) {
        if ([int]$c -eq 8 -or $c -eq "`b") {
            # Backspace - remove last character if any
            if ($chars.Count -gt 0) { $chars.RemoveAt($chars.Count - 1) }
        } elseif ([int]$c -ge 32 -or $c -eq "`t") {
            # Printable character
            $chars.Add($c)
        }
        # Skip other control characters
    }
    return -join $chars
}

function Resolve-SidToUsername {
    param([string]$sid)
    if ($sid -eq "S-1-5-18") { return "NT AUTHORITY\SYSTEM" }
    if ($sid -eq "S-1-5-19") { return "NT AUTHORITY\LocalService" }
    if ($sid -eq "S-1-5-20") { return "NT AUTHORITY\NetworkService" }
    
    # Attempt 1: Live LSASS translate (works for active/domain sessions)
    try {
        $objSID = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $objUser = $objSID.Translate([System.Security.Principal.NTAccount])
        return $objUser.Value
    } catch {}

    # Attempt 2: Local SAM account database (works for local accounts even when logged off)
    try {
        $localUser = Get-LocalUser | Where-Object { $_.SID.Value -eq $sid } | Select-Object -First 1
        if ($localUser) { return "$env:COMPUTERNAME\$($localUser.Name)" }
    } catch {}

    # Attempt 3: Registry ProfileList (catches any account that has ever logged on)
    try {
        $profileKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
        if (Test-Path $profileKey) {
            $profilePath = (Get-ItemProperty -Path $profileKey -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath
            if ($profilePath -match '\\([^\\]+)$') {
                return $Matches[1]
            }
        }
    } catch {}

    # Attempt 4: Azure AD SID (S-1-12-1-*) - extract username from whoami or logged-on user registry
    if ($sid -match '^S-1-12-1-') {
        try {
            # Check CIM for logged-on users matching this SID
            $loggedOn = Get-CimInstance Win32_LoggedOnUser -ErrorAction SilentlyContinue |
                Where-Object { $_.Antecedent -match 'Name="([^"]+)".*Domain="([^"]+)"' } |
                Select-Object -First 1
            if ($loggedOn -and $loggedOn.Antecedent -match 'Name="([^"]+)"') {
                return $Matches[1]
            }
        } catch {}
        # Fall back to profile path if we found one above but username extraction failed
        try {
            $profileKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
            if (Test-Path $profileKey) {
                $profilePath = (Get-ItemProperty -Path $profileKey -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath
                $folderName = Split-Path $profilePath -Leaf
                return "AzureAD\$folderName"
            }
        } catch {}
    }

    return "SID: $sid"
}

function Get-AssociatedUser {
    param([string]$path)
    if (-not $path) { return "SYSTEM / All Users" }
    
    # If the path is inside a user profile, extract the username directly from the path
    if ($path -match '(?i)^[A-Z]:\\Users\\([^\\]+)') {
        $user = $Matches[1]
        if ($user -notin @("Public", "All Users", "Default", "Default User")) {
            return $user
        }
    }
    
    # Fallback to NTFS Owner
    try {
        $owner = (Get-Acl -Path $path -ErrorAction SilentlyContinue).Owner
        if ($owner) { return $owner }
    } catch {}
    
    return "SYSTEM / All Users"
}

function Convert-WildcardToRegex {
    param([string]$pattern)
    if (-not $pattern) { return ".*" }
    
    if ($pattern -match '\*|\?') {
        $escaped = [regex]::Escape($pattern)
        return $escaped.Replace('\*', '.*').Replace('\?', '.')
    }
    return [regex]::Escape($pattern)
}

function Parse-Keywords {
    param([string]$inputString)
    $inputString = $inputString.Trim()
    $keywords = @()
    
    if ($inputString -match '"') {
        $matches = [regex]::Matches($inputString, '"([^"]+)"')
        foreach ($m in $matches) {
            $keywords += $m.Groups[1].Value.Trim()
        }
    } else {
        $keywords = $inputString -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
    }
    
    if ($keywords.Count -eq 0 -and $inputString) {
        $keywords += $inputString
    }
    return $keywords
}

function Extract-FilePath {
    param([string]$cmdline)
    if (-not $cmdline) { return $null }
    
    $expanded = [System.Environment]::ExpandEnvironmentVariables($cmdline)
    
    if ($expanded -match '"([^"]+)"') {
        $path = $Matches[1]
        if (Test-Path $path -PathType Leaf) { return $path }
    }
    
    if ($expanded -match '^([^\s]+\.(exe|dll|bat|ps1|vbs|cmd|scr|msi|jar))') {
        $path = $Matches[1]
        if (Test-Path $path -PathType Leaf) { return $path }
    }
    
    $tokens = $expanded.Split(" ")
    foreach ($token in $tokens) {
        $cleanToken = $token.Trim('"', "'", ',', ';')
        if (Test-Path $cleanToken -PathType Leaf) {
            return $cleanToken
        }
    }
    return $null
}

function Get-FileHashes {
    param([string]$filePath)
    $hashes = @{ SHA1 = "N/A"; SHA256 = "N/A" }
    if ($filePath -and (Test-Path $filePath -PathType Leaf)) {
        try {
            $sha1 = (Get-FileHash -Path $filePath -Algorithm SHA1 -ErrorAction Stop).Hash
            $sha256 = (Get-FileHash -Path $filePath -Algorithm SHA256 -ErrorAction Stop).Hash
            $hashes.SHA1 = $sha1.ToLower()
            $hashes.SHA256 = $sha256.ToLower()
        } catch {}
    }
    return $hashes
}

function Safe-ParseDate {
    param([string]$dateStr)
    $dt = $null
    
    if ([datetime]::TryParse($dateStr, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$dt)) {
        return $dt
    }
    if ([datetime]::TryParse($dateStr, [ref]$dt)) {
        return $dt
    }
    try {
        return Get-Date $dateStr -ErrorAction Stop
    } catch {}
    
    return $null
}

function Parse-Timeframe {
    param([string]$inputString)
    $inputString = $inputString.Trim()
    $endTime = Get-Date
    $startTime = $null

    if ($inputString -match '^(\d+)([mhdD])$') {
        $val = [int]$Matches[1]
        $unit = $Matches[2].ToLower()
        if ($unit -eq 'm') { $startTime = $endTime.AddMinutes(-$val) }
        elseif ($unit -eq 'h') { $startTime = $endTime.AddHours(-$val) }
        elseif ($unit -eq 'd') { $startTime = $endTime.AddDays(-$val) }
        return @{ StartTime = $startTime; EndTime = $endTime }
    }

    if ($inputString -match '(.+)\s+to\s+(.+)') {
        $part1 = $Matches[1].Trim()
        $part2 = $Matches[2].Trim()

        $timeRegex = '^(\d{1,2}):(\d{2})$'
        if ($part1 -match $timeRegex -and $part2 -match $timeRegex) {
            $null = $part1 -match $timeRegex
            $h1 = [int]$Matches[1]
            $m1 = [int]$Matches[2]
            
            $null = $part2 -match $timeRegex
            $h2 = [int]$Matches[1]
            $m2 = [int]$Matches[2]

            $startTime = (Get-Date).Date.AddHours($h1).AddMinutes($m1)
            $endTime = (Get-Date).Date.AddHours($h2).AddMinutes($m2)
            
            if ($endTime -lt $startTime) {
                $startTime = $startTime.AddDays(-1)
            }
            return @{ StartTime = $startTime; EndTime = $endTime }
        }

        $dt1 = Safe-ParseDate -dateStr $part1
        $dt2 = Safe-ParseDate -dateStr $part2

        if ($dt1 -and $dt2) {
            if ($part2 -notmatch '\d{1,2}:\d{2}') {
                $dt2 = $dt2.Date.AddDays(1).AddSeconds(-1)
            }
            return @{ StartTime = $dt1; EndTime = $dt2 }
        }
    }

    $singleDt = Safe-ParseDate -dateStr $inputString
    if ($singleDt) {
        return @{ StartTime = $singleDt; EndTime = $endTime }
    }

    return $null
}

function Get-RegistryRunKeys {
    $results = @()
    $loadedOfflineHives = @()
    
    try {
        # 1. HKLM Run Keys
        $hklmPaths = @(
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
        )
        foreach ($path in $hklmPaths) {
            if (Test-Path $path) {
                $keyItem = Get-Item -Path $path
                $lastModified = if ($keyItem -and $keyItem.LastWriteTime) { $keyItem.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "N/A" }
                $properties = Get-ItemProperty -Path $path
                foreach ($prop in $properties.psobject.properties) {
                    if ($prop.Name -notmatch "^PS[A-Z]+|^_") {
                        $results += [PSCustomObject]@{
                            Path         = $path
                            User         = "NT AUTHORITY\SYSTEM (All Users)"
                            LastModified = $lastModified
                            Name         = $prop.Name
                            Value        = $prop.Value
                        }
                    }
                }
            }
        }
        
        # 2. Loaded HKU Run Keys (Active Users)
        $loadedSids = Get-ChildItem HKU: | Where-Object { $_.PSChildName -notmatch '_Classes$' -and $_.PSChildName -match '^S-1-' }
        foreach ($sidObj in $loadedSids) {
            $sid = $sidObj.PSChildName
            $username = Resolve-SidToUsername -sid $sid
            $hkuPaths = @(
                "HKU:\$sid\Software\Microsoft\Windows\CurrentVersion\Run",
                "HKU:\$sid\Software\Microsoft\Windows\CurrentVersion\RunOnce"
            )
            foreach ($path in $hkuPaths) {
                if (Test-Path $path) {
                    $keyItem = Get-Item -Path $path
                    $lastModified = if ($keyItem -and $keyItem.LastWriteTime) { $keyItem.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "N/A" }
                    $properties = Get-ItemProperty -Path $path
                    foreach ($prop in $properties.psobject.properties) {
                        if ($prop.Name -notmatch "^PS[A-Z]+|^_") {
                            $results += [PSCustomObject]@{
                                Path         = $path
                                User         = $username
                                LastModified = $lastModified
                                Name         = $prop.Name
                                Value        = $prop.Value
                            }
                        }
                    }
                }
            }
        }
        
        # 3. Offline HKU Run Keys (Logged-off Users)
        $userProfiles = Get-ChildItem "C:\Users" -Directory
        foreach ($profile in $userProfiles) {
            if ($profile.Name -in @("All Users", "Default", "Default User", "Public")) { continue }
            
            $tempHiveName = "S1_Triage_$($profile.Name)"
            if (Test-Path "HKU:\$tempHiveName") { continue }
            
            $ntuserPath = Join-Path $profile.FullName "NTUSER.DAT"
            if (Test-Path $ntuserPath) {
                reg.exe load "HKU\$tempHiveName" "$ntuserPath" 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    $loadedOfflineHives += $tempHiveName
                    $offlinePaths = @(
                        "HKU:\$tempHiveName\Software\Microsoft\Windows\CurrentVersion\Run",
                        "HKU:\$tempHiveName\Software\Microsoft\Windows\CurrentVersion\RunOnce"
                    )
                    foreach ($path in $offlinePaths) {
                        if (Test-Path $path) {
                            $keyItem = Get-Item -Path $path
                            $lastModified = if ($keyItem -and $keyItem.LastWriteTime) { $keyItem.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "N/A" }
                            $properties = Get-ItemProperty -Path $path
                            foreach ($prop in $properties.psobject.properties) {
                                if ($prop.Name -notmatch "^PS[A-Z]+|^_") {
                                    $results += [PSCustomObject]@{
                                        Path         = $path
                                        User         = "$($profile.Name) (Offline)"
                                        LastModified = $lastModified
                                        Name         = $prop.Name
                                        Value        = $prop.Value
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    } finally {
        foreach ($hive in $loadedOfflineHives) {
            [GC]::Collect()
            [GC]::WaitForPendingFinalizers()
            reg.exe unload "HKU\$hive" 2>&1 | Out-Null
        }
    }
    return $results
}

function Get-FileLockHolders {
    param([string]$filePath)
    $holders = [System.Collections.Generic.List[PSCustomObject]]::new()
    $fileName = [System.IO.Path]::GetFileName($filePath)
    $isFolder = Test-Path $filePath -PathType Container
    $allProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue

    foreach ($proc in $allProcs) {
        $matched = $false

        # Check executable path exact match (file case)
        if ($proc.ExecutablePath -and $proc.ExecutablePath -eq $filePath) { $matched = $true }

        # Check if the process is running from inside the target folder (folder case)
        if (-not $matched -and $isFolder -and $proc.ExecutablePath) {
            if ($proc.ExecutablePath -like "$filePath\*") { $matched = $true }
        }

        # Check if process is loading this as a DLL/module
        if (-not $matched -and $proc.ProcessId -gt 0) {
            try {
                $psProc = Get-Process -Id $proc.ProcessId -ErrorAction SilentlyContinue
                if ($psProc -and $psProc.Modules) {
                    foreach ($mod in $psProc.Modules) {
                        if ($mod.FileName -ieq $filePath) { $matched = $true; break }
                        if ($isFolder -and $mod.FileName -like "$filePath\*") { $matched = $true; break }
                    }
                }
            } catch {}
        }

        # Check if the target file/folder appears in the process's command line arguments.
        # This catches helper processes (msiexec.exe /i, rundll32.exe, regsvr32.exe, etc.) that
        # hold a lock on a file passed to them as an argument rather than being the file itself.
        if (-not $matched -and $proc.CommandLine) {
            if ($proc.CommandLine -like "*$filePath*") { $matched = $true }
        }

        if ($matched) {
            # Check if there is a service associated with this process
            $svcName = $null
            try {
                $svc = Get-CimInstance Win32_Service -Filter "ProcessId=$($proc.ProcessId)" -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($svc) { $svcName = $svc.Name }
            } catch {}

            $holders.Add([PSCustomObject]@{
                PID         = $proc.ProcessId
                ProcessName = $proc.Name
                ExePath     = $proc.ExecutablePath
                ServiceName = $svcName
            })
        }
    }

    # Also check services whose binary path contains the file or is inside the target folder
    try {
        $services = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
            Where-Object {
                $_.PathName -and $_.State -eq 'Running' -and (
                    ($_.PathName -like "*$fileName*") -or
                    ($isFolder -and $_.PathName -like "*$filePath*")
                )
            }
        foreach ($svc in $services) {
            $alreadyAdded = $holders | Where-Object { $_.ServiceName -eq $svc.Name }
            if (-not $alreadyAdded) {
                $holders.Add([PSCustomObject]@{
                    PID         = $svc.ProcessId
                    ProcessName = $svc.Name
                    ExePath     = $svc.PathName
                    ServiceName = $svc.Name
                })
            }
        }
    } catch {}

    return $holders
}

function Invoke-Remediation {
    param([PSCustomObject]$item)

    $type = $item.RemediationType
    $path = $item.RemediationPath

    Write-Host ""
    Write-Host "  [!] Selected for removal:" -ForegroundColor Yellow
    Write-Host "      Tool/Name : $($item.Name)" -ForegroundColor White
    Write-Host "      Type      : $type" -ForegroundColor White
    Write-Host "      Target    : $path" -ForegroundColor White
    Write-Host ""
    $confirm = Read-Host "  [?] Confirm removal? (Y/N)"
    if ($confirm -ne 'Y' -and $confirm -ne 'y') {
        Write-Host "  [-] Skipped." -ForegroundColor DarkGray
        return $false
    }

    try {
        switch ($type) {

            "Registry" {
                # If this path references an offline triage hive (S1_Triage_*) that was already
                # unloaded after the scan completed, re-mount the correct user's NTUSER.DAT on
                # demand so remediation can proceed, then unload it again afterward.
                $reMountedHive = $null
                if ($path -match '^HKU:\\(S1_Triage_(MRU_)?([^\\]+))\\') {
                    $hiveName  = $Matches[1]
                    $isMru     = [bool]$Matches[2]
                    $userName  = $Matches[3]
                    if (-not (Test-Path "HKU:\$hiveName")) {
                        $profilePath = "C:\Users\$userName\NTUSER.DAT"
                        if (Test-Path $profilePath) {
                            reg.exe load "HKU\$hiveName" "$profilePath" 2>&1 | Out-Null
                            if (Test-Path "HKU:\$hiveName") {
                                $reMountedHive = $hiveName
                                Write-Host "  [*] Re-mounted offline hive for $userName to complete remediation..." -ForegroundColor DarkGray
                            } else {
                                Write-Host "  [-] Could not re-mount offline hive for $userName (profile may be in use)." -ForegroundColor Red
                                return $false
                            }
                        } else {
                            Write-Host "  [-] NTUSER.DAT not found for $userName at $profilePath" -ForegroundColor Red
                            return $false
                        }
                    }
                }

                $removeResult = $true
                if (Test-Path $path) {
                    try {
                        Remove-Item -Path $path -Recurse -Force -ErrorAction Stop
                        Write-Host "  [+] Registry key removed: $path" -ForegroundColor Green
                    } catch {
                        Write-Host "  [-] Failed to remove registry key: $_" -ForegroundColor Red
                        $removeResult = $false
                    }
                } else {
                    # Might be a value rather than a key  -  try parent key
                    $parent = Split-Path $path -Parent
                    $valueName = Split-Path $path -Leaf
                    if (Test-Path $parent) {
                        try {
                            Remove-ItemProperty -Path $parent -Name $valueName -Force -ErrorAction Stop
                            Write-Host "  [+] Registry value removed: $valueName from $parent" -ForegroundColor Green
                        } catch {
                            Write-Host "  [-] Failed to remove registry value: $_" -ForegroundColor Red
                            $removeResult = $false
                        }
                    } else {
                        Write-Host "  [-] Registry path not found: $path" -ForegroundColor Red
                        $removeResult = $false
                    }
                }

                # Unload the hive again if we re-mounted it, so we don't leave it locked
                if ($reMountedHive) {
                    [GC]::Collect()
                    [GC]::WaitForPendingFinalizers()
                    Start-Sleep -Milliseconds 300
                    reg.exe unload "HKU\$reMountedHive" 2>&1 | Out-Null
                }

                return $removeResult
            }

            "Task" {
                # RemediationPath stored as \TaskPath\TaskName or just TaskName
                $taskName = Split-Path $path -Leaf
                $taskPath = Split-Path $path -Parent
                if (-not $taskPath -or $taskPath -eq '.') { $taskPath = '\' }

                # Try exact match with full path first
                $task = Get-ScheduledTask -TaskName $taskName -TaskPath "$taskPath\" -ErrorAction SilentlyContinue
                if (-not $task) {
                    # Fall back to name-only search across all paths
                    $task = Get-ScheduledTask | Where-Object { $_.TaskName -eq $taskName } | Select-Object -First 1
                }
                if ($task) {
                    Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false -ErrorAction Stop
                    # Verify it's actually gone
                    $verify = Get-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue
                    if ($verify) {
                        Write-Host "  [!] Task still exists after removal attempt  -  may require manual deletion." -ForegroundColor Red
                        return $false
                    }
                    Write-Host "  [+] Scheduled task removed: $path" -ForegroundColor Green
                } else {
                    Write-Host "  [-] Scheduled task not found: $path" -ForegroundColor Red
                    return $false
                }
                return $true
            }

            "Service" {
                $svc = Get-Service -Name $path -ErrorAction SilentlyContinue
                if ($svc) {
                    Stop-Service -Name $path -Force -ErrorAction SilentlyContinue
                    sc.exe delete $path | Out-Null
                    Write-Host "  [+] Service stopped and deleted: $path" -ForegroundColor Green
                } else {
                    Write-Host "  [-] Service not found: $path" -ForegroundColor Red
                    return $false
                }
                return $true
            }

            "Uninstall" {
                # If this path references an offline app-scan hive (S1_Apps_*) that was already
                # unloaded after the scan completed, re-mount the correct user's NTUSER.DAT on
                # demand so remediation can proceed, then unload it again afterward.
                $reMountedAppHive = $null
                if ($path -match 'HKU:\\(S1_Apps_([^\\]+))\\') {
                    $hiveName = $Matches[1]
                    $userName = $Matches[2]
                    if (-not (Test-Path "HKU:\$hiveName")) {
                        $profilePath = "C:\Users\$userName\NTUSER.DAT"
                        if (Test-Path $profilePath) {
                            reg.exe load "HKU\$hiveName" "$profilePath" 2>&1 | Out-Null
                            if (Test-Path "HKU:\$hiveName") {
                                $reMountedAppHive = $hiveName
                                Write-Host "  [*] Re-mounted offline hive for $userName to complete remediation..." -ForegroundColor DarkGray
                            } else {
                                Write-Host "  [-] Could not re-mount offline hive for $userName (profile may be in use)." -ForegroundColor Red
                                return $false
                            }
                        } else {
                            Write-Host "  [-] NTUSER.DAT not found for $userName at $profilePath" -ForegroundColor Red
                            return $false
                        }
                    }
                }

                # RemediationPath is the full registry path to the uninstall key (e.g. HKLM:\...\Uninstall\{GUID})
                $uninstallResult = $true
                if (-not (Test-Path $path)) {
                    Write-Host "  [-] Uninstall registry key not found: $path" -ForegroundColor Red
                    $uninstallResult = $false
                } else {
                    $appInfo = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
                    $uninstallStr = $appInfo.QuietUninstallString
                    if (-not $uninstallStr) { $uninstallStr = $appInfo.UninstallString }

                    if (-not $uninstallStr) {
                        Write-Host "  [-] No uninstall command found for this application. Manual removal required." -ForegroundColor Red
                        Write-Host "      Registry entry remains at: $path" -ForegroundColor DarkGray
                        $uninstallResult = $false
                    } else {
                        Write-Host "  [*] Running uninstaller: $uninstallStr" -ForegroundColor DarkGray
                        try {
                            if ($uninstallStr -match '^"?([^"]+\.exe)"?\s*(.*)$') {
                                $exePath = $Matches[1]
                                $exeArgs = $Matches[2]
                                if ($exePath -match '(?i)msiexec' -and $exeArgs -notmatch '(?i)/q') {
                                    $exeArgs = "$exeArgs /qn"
                                }
                                Start-Process -FilePath $exePath -ArgumentList $exeArgs -Wait -WindowStyle Hidden -ErrorAction Stop
                            } else {
                                Invoke-Expression $uninstallStr
                            }
                            Write-Host "  [+] Uninstaller completed for: $($appInfo.DisplayName)" -ForegroundColor Green
                        } catch {
                            Write-Host "  [-] Uninstaller failed to run: $_" -ForegroundColor Red
                            $uninstallResult = $false
                        }
                    }
                }

                # Unload the hive again if we re-mounted it
                if ($reMountedAppHive) {
                    [GC]::Collect()
                    [GC]::WaitForPendingFinalizers()
                    Start-Sleep -Milliseconds 300
                    reg.exe unload "HKU\$reMountedAppHive" 2>&1 | Out-Null
                }

                return $uninstallResult
            }

            "Appx" {
                # RemediationPath format: "PackageFullName|UserSID"
                $parts = $path -split '\|', 2
                $packageFullName = $parts[0]
                $userSid = if ($parts.Count -gt 1) { $parts[1] } else { "" }

                if (-not $packageFullName) {
                    Write-Host "  [-] No package name provided for AppX removal." -ForegroundColor Red
                    return $false
                }

                Write-Host "  [*] Removing AppX package: $packageFullName" -ForegroundColor DarkGray
                try {
                    if ($userSid) {
                        Remove-AppxPackage -Package $packageFullName -User $userSid -ErrorAction Stop
                        Write-Host "  [+] AppX package removed for user SID $userSid`: $packageFullName" -ForegroundColor Green
                    } else {
                        # No specific user resolved - attempt removal for all users with this package registered
                        $allUserPkgs = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.PackageFullName -eq $packageFullName }
                        if (-not $allUserPkgs) {
                            Write-Host "  [-] Package not found: $packageFullName (may have already been removed)" -ForegroundColor Red
                            return $false
                        }
                        $removedAny = $false
                        foreach ($upkg in $allUserPkgs) {
                            foreach ($userInfo in $upkg.PackageUserInformation) {
                                try {
                                    Remove-AppxPackage -Package $packageFullName -User $userInfo.UserSecurityId.Sid -ErrorAction Stop
                                    Write-Host "  [+] AppX package removed for $($userInfo.UserSecurityId.Sid): $packageFullName" -ForegroundColor Green
                                    $removedAny = $true
                                } catch {
                                    Write-Host "  [-] Failed to remove for $($userInfo.UserSecurityId.Sid): $_" -ForegroundColor Red
                                }
                            }
                        }
                        if (-not $removedAny) { return $false }
                    }
                } catch {
                    Write-Host "  [-] AppX removal failed: $_" -ForegroundColor Red
                    return $false
                }
                return $true
            }

            "File" {
                if (-not (Test-Path $path)) {
                    Write-Host "  [-] Path not found: $path" -ForegroundColor Red
                    return $false
                }

                # First attempt
                try {
                    Remove-Item -Path $path -Recurse -Force -ErrorAction Stop
                    Write-Host "  [+] File/folder removed: $path" -ForegroundColor Green
                    return $true
                } catch {
                    Write-Host "  [!] Deletion failed: $_" -ForegroundColor Red
                    Write-Host "  [*] Searching for processes/services holding this file..." -ForegroundColor Yellow
                }

                # Find lock holders
                $holders = Get-FileLockHolders -filePath $path
                if ($holders.Count -eq 0) {
                    Write-Host "  [-] No processes found holding this file." -ForegroundColor DarkGray
                    Write-Host "      It may be locked by AV, a kernel driver, or Windows Explorer." -ForegroundColor DarkGray
                    return $false
                }

                Write-Host ""
                Write-Host "  [!] The following are actively using this file:" -ForegroundColor Red
                foreach ($h in $holders) {
                    Write-Host "      PID $($h.PID) | $($h.ProcessName)" -NoNewline -ForegroundColor Yellow
                    if ($h.ServiceName) { Write-Host " (Service: $($h.ServiceName))" -NoNewline -ForegroundColor Cyan }
                    Write-Host ""
                    Write-Host "      Path: $($h.ExePath)" -ForegroundColor DarkGray
                }
                Write-Host ""

                $stopConfirm = Read-Host "  [?] Stop these processes/services and retry deletion? (Y/N)"
                if ($stopConfirm -ne 'Y' -and $stopConfirm -ne 'y') {
                    Write-Host "  [-] Skipped." -ForegroundColor DarkGray
                    return $false
                }

                foreach ($h in $holders) {
                    # Stop service first if associated
                    if ($h.ServiceName) {
                        try {
                            Stop-Service -Name $h.ServiceName -Force -ErrorAction Stop
                            Write-Host "  [+] Service stopped: $($h.ServiceName)" -ForegroundColor Green
                        } catch {
                            Write-Host "  [-] Could not stop service $($h.ServiceName): $_" -ForegroundColor Red
                        }
                    }
                    # Kill the process
                    try {
                        Stop-Process -Id $h.PID -Force -ErrorAction Stop
                        Write-Host "  [+] Process terminated: PID $($h.PID) ($($h.ProcessName))" -ForegroundColor Green
                    } catch {
                        Write-Host "  [-] Could not stop PID $($h.PID): $_" -ForegroundColor Red
                    }
                }

                # Brief pause for handles to release
                Start-Sleep -Milliseconds 500

                # Retry deletion
                try {
                    Remove-Item -Path $path -Recurse -Force -ErrorAction Stop
                    Write-Host "  [+] File/folder removed: $path" -ForegroundColor Green
                    return $true
                } catch {
                    Write-Host "  [!] Deletion still failed after stopping processes: $_" -ForegroundColor Red
                    Write-Host "      The file may be held by AV, a kernel driver, or Windows itself." -ForegroundColor DarkGray
                    return $false
                }
            }

            "Process" {
                $targetPid = [int]$path
                $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
                if ($proc) {
                    Stop-Process -Id $targetPid -Force -ErrorAction Stop
                    Write-Host "  [+] Process terminated: PID $targetPid ($($proc.Name))" -ForegroundColor Green
                } else {
                    Write-Host "  [-] Process PID $targetPid not found (may have already exited)." -ForegroundColor Red
                    return $false
                }
                return $true
            }

            "WMI" {
                # RemediationPath format: "Filter:<name>" or "Consumer:<name>" or "Binding:<name>"
                if ($path -match '^Filter:(.+)$') {
                    $name = $Matches[1]
                    Get-WMIObject -Namespace root\subscription -Class __EventFilter -Filter "Name='$name'" -ErrorAction Stop | Remove-WmiObject
                    Write-Host "  [+] WMI Event Filter removed: $name" -ForegroundColor Green
                } elseif ($path -match '^Consumer:(.+)$') {
                    $name = $Matches[1]
                    Get-WMIObject -Namespace root\subscription -Class __EventConsumer -Filter "Name='$name'" -ErrorAction Stop | Remove-WmiObject
                    Write-Host "  [+] WMI Event Consumer removed: $name" -ForegroundColor Green
                } elseif ($path -match '^Binding:(.+)$') {
                    $name = $Matches[1]
                    Get-WMIObject -Namespace root\subscription -Class __FilterToConsumerBinding | Where-Object { $_.Filter -match $name -or $_.Consumer -match $name } | Remove-WmiObject
                    Write-Host "  [+] WMI Binding removed: $name" -ForegroundColor Green
                } else {
                    Write-Host "  [-] Unknown WMI path format: $path" -ForegroundColor Red
                    return $false
                }
                return $true
            }

            "None" {
                Write-Host "  [-] No automated remediation available for this item type." -ForegroundColor DarkGray
                Write-Host "      Manual investigation required." -ForegroundColor DarkGray
                return $false
            }

            default {
                Write-Host "  [-] Unknown remediation type: $type" -ForegroundColor Red
                return $false
            }
        }
    } catch {
        Write-Host "  [!] Remediation failed: $_" -ForegroundColor Red
        return $false
    }
}


function Process-RemediationLoop {
    param(
        [array]$items,
        [string]$title,
        [switch]$showSCOption,
        [switch]$noRemediation,
        [switch]$showEventLogOption,
        [switch]$showBackOption,
        [int]$eventLogCount = 0
    )
    
    $activeItems = $items
    if (-not $activeItems) { $activeItems = @() }
    $loop = $true
    $pageSize = 80
    $currentPage = 0
    
    while ($loop -and $activeItems.Count -gt 0) {
        # Only use paging if total results exceed 40
        $usePaging = $activeItems.Count -gt 80
        $totalPages = if ($usePaging) { [Math]::Ceiling($activeItems.Count / $pageSize) } else { 1 }
        
        if ($currentPage -ge $totalPages) { $currentPage = $totalPages - 1 }
        if ($currentPage -lt 0) { $currentPage = 0 }

        Show-Banner
        Write-Host "===============================================================" -ForegroundColor DarkCyan
        Write-Host "  $title" -ForegroundColor Yellow
        Write-Host "===============================================================" -ForegroundColor DarkCyan
        if ($usePaging) {
            Write-Host "  Total Findings: $($activeItems.Count) | Page $($currentPage + 1) of $totalPages" -ForegroundColor DarkGray
            Write-Host "===============================================================" -ForegroundColor DarkCyan
        } else {
            Write-Host "  Total Findings: $($activeItems.Count)" -ForegroundColor DarkGray
            Write-Host "===============================================================" -ForegroundColor DarkCyan
        }
        
        # Re-index remaining active items globally
        $index = 1
        foreach ($item in $activeItems) {
            if ($item.psobject.properties['MenuIndex']) {
                $item.psobject.properties.Remove('MenuIndex')
            }
            $item | Add-Member -MemberType NoteProperty -Name "MenuIndex" -Value $index
            $index++
        }
        
        # Slice active items if paging is active
        $pageItems = $activeItems
        if ($usePaging) {
            $startIndex = $currentPage * $pageSize
            $endIndex = [Math]::Min(($startIndex + $pageSize - 1), ($activeItems.Count - 1))
            $pageItems = $activeItems[$startIndex..$endIndex]
        }

        # Group and Display
        $groupedByType = $pageItems | Group-Object Type
        foreach ($typeGroup in $groupedByType) {
            Write-Host "`n===============================================================" -ForegroundColor DarkCyan
            Write-Host "  CATEGORY: $($typeGroup.Name)" -ForegroundColor Cyan
            Write-Host "===============================================================" -ForegroundColor DarkCyan
            
            $groupedByUser = $typeGroup.Group | Group-Object User
            foreach ($userGroup in $groupedByUser) {
                Write-Host "`n  [+] User/Context: " -NoNewline -ForegroundColor White
                Write-Host "$($userGroup.Name)" -ForegroundColor Cyan
                Write-Host "  ---------------------------------------------------" -ForegroundColor DarkGray
                
                foreach ($item in $userGroup.Group) {
                    # --- Name / label line ---
                    if ($typeGroup.Name -eq "ScreenConnect Event") {
                        Write-Host "   [$($item.MenuIndex)] Message   : " -NoNewline -ForegroundColor White
                        Write-Host $item.Name -ForegroundColor Green
                        Write-Host "       Timestamp : $($item.Timestamp)" -ForegroundColor DarkGray
                    } elseif ($typeGroup.Name -eq "History") {
                        Write-Host "   [$($item.MenuIndex)] URL       : $($item.Name)" -ForegroundColor White
                    } else {
                        Write-Host "   [$($item.MenuIndex)] Name      : $($item.Name)" -ForegroundColor White
                        Write-Host "       Timestamp : $($item.Timestamp)" -ForegroundColor DarkGray
                    }
                    
                    # --- Value / detail block ---
                    if ($typeGroup.Name -eq "ScreenConnect Event") {
                        $scParts = @{}
                        $item.Value -split '\|' | ForEach-Object {
                            if ($_ -match '^(SC|EXE|RELAY|PS4104):(.*)$') { $scParts[$Matches[1]] = $Matches[2].Trim() }
                        }
                        if ($scParts['EXE'])    { Write-Host "       Exe Path  : " -NoNewline -ForegroundColor White;   Write-Host $scParts['EXE']    -ForegroundColor Cyan }
                        if ($scParts['RELAY'])  { Write-Host "       Relay     : " -NoNewline -ForegroundColor White;   Write-Host $scParts['RELAY']  -ForegroundColor DarkYellow }
                        if ($scParts['PS4104']) {
                            Write-Host "       Command   : " -NoNewline -ForegroundColor White
                            $cmdLines = $scParts['PS4104'] -split "`r?`n" | Where-Object { $_.Trim() }
                            $first = $true
                            foreach ($cl in $cmdLines) {
                                if ($first) { Write-Host $cl -ForegroundColor Green; $first = $false }
                                else        { Write-Host "                  $cl" -ForegroundColor Green }
                            }
                        }
                    } elseif ($typeGroup.Name -eq "History") {
                        $histParts   = $item.Value -split "`nURL: "
                        $histBrowser = $histParts[0] -replace "^Browser: ",""
                        $histUrl     = if ($histParts.Count -gt 1) { $histParts[1] } else { $item.Name }
                        Write-Host "       Visited   : $($item.Timestamp)" -ForegroundColor DarkGray
                        Write-Host "       Browser   : $histBrowser" -ForegroundColor Green
                        if ($item.Name -ne $histUrl) {
                            Write-Host "       Title     : $($item.Name)" -ForegroundColor Cyan
                        }
                        Write-Host "       URL       : $histUrl" -ForegroundColor Green
                    } elseif ($typeGroup.Name -like "Event:*") {
                        $segments = $item.Value -split ' \| '
                        foreach ($seg in $segments) {
                            if ($seg -match '^([^:]+):\s*(.*)$') {
                                Write-Host "       " -NoNewline
                                Write-Host "$($Matches[1].PadRight(12)): " -NoNewline -ForegroundColor Yellow
                                Write-Host $Matches[2] -ForegroundColor Green
                            } else {
                                Write-Host "       $seg" -ForegroundColor Green
                            }
                        }
                    } elseif ($typeGroup.Name -eq "Browser History") {
                        $parts = @{}
                        $item.Value -split '\|' | ForEach-Object {
                            if ($_ -match '^([^:]+):(.*)$') { $parts[$Matches[1]] = $Matches[2].Trim() }
                        }
                        $isDownload = $item.Name -like "DOWNLOAD:*"
                        Write-Host "       Browser   : " -NoNewline -ForegroundColor White
                        Write-Host $item.Browser -ForegroundColor DarkGray
                        if ($isDownload) {
                            Write-Host "       State     : " -NoNewline -ForegroundColor White;  Write-Host $parts['DOWNLOAD'] -ForegroundColor Green
                            Write-Host "       File      : " -NoNewline -ForegroundColor White;  Write-Host $parts['FILE']     -ForegroundColor Cyan
                            Write-Host "       Size      : " -NoNewline -ForegroundColor White;  Write-Host $parts['SIZE']     -ForegroundColor DarkGray
                        } else {
                            Write-Host "       URL       : " -NoNewline -ForegroundColor White;  Write-Host $parts['URL']      -ForegroundColor Cyan
                            Write-Host "       Source    : " -NoNewline -ForegroundColor White;  Write-Host $parts['VISIT']    -ForegroundColor DarkGray
                            Write-Host "       Duration  : " -NoNewline -ForegroundColor White;  Write-Host "$($parts['DUR'])s  |  Visits: $($parts['COUNT'])" -ForegroundColor DarkGray
                        }

                    } elseif ($typeGroup.Name -eq "Extension") {
                        Write-Host "       $($item.Value)" -ForegroundColor Green
                    } elseif ($typeGroup.Name -match "Scheduled Task|Service|Process|WMI|RunMRU") {
                        Write-Host "       Action    : $($item.Value)" -ForegroundColor Green
                    } elseif ($typeGroup.Name -eq "Installed Program Match" -or $typeGroup.Name -eq "AppX Package Match") {
                        $ipParts = $item.Value -split '\|'
                        foreach ($seg in $ipParts) {
                            if ($seg -match '^([^:]+):\s*(.*)$') {
                                Write-Host "       $($Matches[1].Trim().PadRight(10)): " -NoNewline -ForegroundColor White
                                Write-Host $Matches[2].Trim() -ForegroundColor Green
                            }
                        }
                    } elseif ($typeGroup.Name -like "RMM:*" -and $item.Value -match '\| Instance ID: ') {
                        # Prefetch evidence - split path, instance ID, and note into separately colored segments
                        $pfParts = $item.Value -split '\s*\|\s*'
                        Write-Host "       Path/Value: " -NoNewline -ForegroundColor White
                        Write-Host $pfParts[0] -ForegroundColor Green
                        foreach ($seg in $pfParts[1..($pfParts.Count-1)]) {
                            if ($seg -match '^Instance ID:\s*(.+)$') {
                                Write-Host "       Instance ID: " -NoNewline -ForegroundColor White
                                Write-Host $Matches[1] -ForegroundColor Cyan
                            } else {
                                Write-Host "       Note      : " -NoNewline -ForegroundColor White
                                Write-Host $seg -ForegroundColor DarkGray
                            }
                        }
                    } else {
                        Write-Host "       Path/Value: $($item.Value)" -ForegroundColor Green
                    }

                    if ($item.SHA1 -and $item.SHA1 -ne "N/A") {
                        # RMM: ScreenConnect relay info stored in SHA1 field
                        if ($typeGroup.Name -like "RMM:*" -and $item.SHA1 -notmatch '^[a-f0-9]{40}$') {
                            Write-Host "       Relay     : " -NoNewline -ForegroundColor White
                            if ($item.SHA1 -match '\[OURS\]') {
                                $relayBase = $item.SHA1 -replace '\s*\[OURS\]',''
                                Write-Host $relayBase -NoNewline -ForegroundColor DarkYellow
                                Write-Host "  [OURS]" -ForegroundColor Green
                            } elseif ($item.SHA1 -match '\[UNKNOWN') {
                                $relayBase = $item.SHA1 -replace '\s*\[UNKNOWN[^\]]*\]',''
                                $trustTag  = [regex]::Match($item.SHA1, '\[UNKNOWN[^\]]*\]').Value
                                Write-Host $relayBase -NoNewline -ForegroundColor DarkYellow
                                Write-Host "  $trustTag" -ForegroundColor Red
                            } else {
                                Write-Host $item.SHA1 -ForegroundColor DarkYellow
                            }
                        } else {
                            Write-Host "       SHA1      : $($item.SHA1)" -ForegroundColor DarkYellow
                            Write-Host "       SHA256    : $($item.SHA256)" -ForegroundColor DarkYellow
                        }
                    }
                    Write-Host ""
                }
            }
        }
        
        Write-Host "`n---------------------------------------------------------------" -ForegroundColor DarkCyan
        if ($usePaging) {
            Write-Host "  Navigation: [N] Next Page | [P] Previous Page" -ForegroundColor Cyan
        }
        if ($showSCOption) {
            Write-Host "  [S]  View ScreenConnect Session History" -ForegroundColor Cyan
        }
        if ($showEventLogOption) {
            Write-Host "  [E]  View Related Event Log Matches ($eventLogCount found)" -ForegroundColor Cyan
        }
        if ($showBackOption) {
            Write-Host "  [B]  Back to RMM Results" -ForegroundColor Cyan
        }
        if ($noRemediation) {
            Write-Host "  [R]  Return to Menu" -ForegroundColor Cyan
        } else {
            Write-Host "  Remediation: Enter number(s) (e.g., 1,3,5) | [R] Return to Menu" -ForegroundColor Cyan
        }
        Write-Host "---------------------------------------------------------------" -ForegroundColor DarkCyan
        $script:RemediationRemainingItems = @($activeItems)
        $remedChoice = Repair-Input (Read-Host " [+] Select Option")
        
        if ($remedChoice -eq 'R' -or $remedChoice -eq 'r' -or -not $remedChoice) {
            $loop = $false
            return # Safe return to caller function
        }

        if ($showSCOption -and ($remedChoice -eq 'S' -or $remedChoice -eq 's')) {
            $loop = $false
            return 'SC_HISTORY'
        }

        if ($showEventLogOption -and ($remedChoice -eq 'E' -or $remedChoice -eq 'e')) {
            $loop = $false
            return 'VIEW_EVENT_LOGS'
        }

        if ($showBackOption -and ($remedChoice -eq 'B' -or $remedChoice -eq 'b')) {
            $loop = $false
            return 'BACK'
        }
        
        if ($usePaging -and ($remedChoice -eq 'N' -or $remedChoice -eq 'n')) {
            if ($currentPage -lt ($totalPages - 1)) { $currentPage++ }
            continue
        }
        
        if ($usePaging -and ($remedChoice -eq 'P' -or $remedChoice -eq 'p')) {
            if ($currentPage -gt 0) { $currentPage-- }
            continue
        }
        
        if ($noRemediation) {
            Write-Host "[-] No remediation available in this view." -ForegroundColor Red
            Start-Sleep -Seconds 1
            continue
        }
        $choices = $remedChoice -split '[,\s;]+' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ }
        
        if ($choices.Count -eq 0) {
            Write-Host "[-] Invalid selection." -ForegroundColor Red
            Start-Sleep -Seconds 1
            continue
        }
        
        $remediatedIndices = @()
        $deletedFolders = @()
        foreach ($choice in $choices) {
            $selectedItem = $activeItems | Where-Object { $_.MenuIndex -eq $choice }
            if ($selectedItem) {
                $wasFolder = ($selectedItem.RemediationType -eq "File") -and (Test-Path $selectedItem.RemediationPath -PathType Container -ErrorAction SilentlyContinue)
                $success = Invoke-Remediation -item $selectedItem
                if ($success) {
                    $remediatedIndices += $choice
                    if ($wasFolder) { $deletedFolders += $selectedItem.RemediationPath }
                }
            } else {
                Write-Host "[-] Index [$choice] not found." -ForegroundColor Red
                Start-Sleep -Seconds 1
            }
        }
        
        if ($remediatedIndices.Count -gt 0) {
            $activeItems = $activeItems | Where-Object { $_.MenuIndex -notin $remediatedIndices }
        }

        # If a folder was successfully deleted, drop any remaining results nested inside it
        # (their paths are now guaranteed gone, so re-selecting them would only show "Path not found")
        if ($deletedFolders.Count -gt 0) {
            $staleCount = 0
            foreach ($folder in $deletedFolders) {
                $stale = $activeItems | Where-Object { $_.RemediationPath -and $_.RemediationPath -like "$folder\*" }
                if ($stale) {
                    $staleCount += @($stale).Count
                    $activeItems = $activeItems | Where-Object { -not ($_.RemediationPath -and $_.RemediationPath -like "$folder\*") }
                }
            }
            if ($staleCount -gt 0) {
                Write-Host "  [+] Removed $staleCount stale result(s) nested inside deleted folder(s)." -ForegroundColor DarkGray
            }
        }
    }
    
    if ($activeItems.Count -eq 0) {
        Write-Host "`n[+] All identified items have been successfully remediated!" -ForegroundColor Green
        Pause
    }
}

function Get-Persistence {
    Show-Banner
    Write-Host "  HUNT FOR PERSISTENCE" -ForegroundColor Yellow
    Write-Host "  ---------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host ""
    $confirm = Read-Host " [?] Press ENTER to begin scan or Q to cancel"
    if ($confirm -eq 'Q' -or $confirm -eq 'q') { return }
    Write-Host ""
    Write-Host "[*] Scanning for common persistence mechanisms..." -ForegroundColor Yellow
    $results = @()

    # --- 1. REGISTRY RUN KEYS (HKLM, Loaded HKU, and Offline HKU) ---
    Write-Host "[*] Checking Registry Run Keys..." -ForegroundColor DarkGray
    try {
        $regKeys = Get-RegistryRunKeys
        Write-Host "    Found $($regKeys.Count) run key entries" -ForegroundColor DarkGray
        foreach ($rk in $regKeys) {
            $resolvedPath = if ($rk.Value) { Extract-FilePath -cmdline $rk.Value } else { $null }
            $hashes = Get-FileHashes -filePath $resolvedPath
            $results += [PSCustomObject]@{
                Type            = "Registry Run Keys"
                User            = $rk.User
                Timestamp       = "Modified: $($rk.LastModified)"
                Name            = $rk.Name
                Value           = $rk.Value
                SHA1            = $hashes.SHA1
                SHA256          = $hashes.SHA256
                RemediationType = "Registry"
                RemediationPath = $rk.Path
            }
        }
    } catch {
        Write-Host "[-] Error scanning Registry Run Keys: $_" -ForegroundColor Red
    }

    # --- 2. SCHEDULED TASKS ---
    Write-Host "[*] Checking Scheduled Tasks..." -ForegroundColor DarkGray
    try {
        $tasks = Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch "^\\Microsoft\\" -and $_.State -ne "Disabled" }
        Write-Host "    Found $($tasks.Count) non-Microsoft active tasks to review" -ForegroundColor DarkGray
        foreach ($task in $tasks) {
            try {
                $taskInfo = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue
                $lastRun = if ($taskInfo -and $taskInfo.LastRunTime) { $taskInfo.LastRunTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "Never" }
                
                $action = ""
                if ($task.Actions -and $task.Actions.Count -gt 0) {
                    $act = $task.Actions[0]
                    if ($act) {
                        if ($act.PSObject.Properties['Execute']) {
                            $action = ($act.Execute + " " + $act.Arguments).Trim()
                        } elseif ($act.PSObject.Properties['ClassId']) {
                            $action = "COM Handler: " + $act.ClassId
                        } else {
                            $action = $act.ToString()
                        }
                    }
                }
                if (-not $action) { $action = "N/A (Custom/COM Handler)" }
                
                $principal = "SYSTEM / Unknown"
                if ($task.Principal) {
                    if ($task.Principal.UserId) { 
                        $principal = $task.Principal.UserId 
                    } elseif ($task.Principal.GroupId) {
                        $principal = $task.Principal.GroupId
                    }
                }

                $resolvedPath = if ($action) { Extract-FilePath -cmdline $action } else { $null }
                $hashes = Get-FileHashes -filePath $resolvedPath

                $results += [PSCustomObject]@{
                    Type            = "Scheduled Tasks"
                    User            = $principal
                    Timestamp       = "Last Run: $lastRun"
                    Name            = $task.TaskName
                    Value           = $action
                    SHA1            = $hashes.SHA1
                    SHA256          = $hashes.SHA256
                    RemediationType = "Task"
                    RemediationPath = "$($task.TaskPath.TrimEnd('/'))\$($task.TaskName)"
                }
            } catch {}
        }
    } catch {
        Write-Host "[-] Error scanning Scheduled Tasks: $_" -ForegroundColor Red
    }

    # --- 3. SERVICES ---
    try {
        Write-Host "[*] Scanning System Services..." -ForegroundColor Yellow
        $services = Get-CimInstance Win32_Service | Where-Object {
            $_.StartMode -in @("Auto", "Manual") -and (
                $_.PathName -match "powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin" -or
                $_.PathName -match "C:\\Users\\|C:\\ProgramData\\|C:\\Temp\\|C:\\Windows\\Temp\\" -or
                ($_.PathName -notmatch '^"?C:\\Windows' -and $_.PathName -notmatch '^"?C:\\Program Files')
            )
        }
        foreach ($service in $services) {
            $resolvedPath = if ($service.PathName) { Extract-FilePath -cmdline $service.PathName } else { $null }
            $hashes = Get-FileHashes -filePath $resolvedPath

            $results += [PSCustomObject]@{
                Type            = "Services"
                User            = $service.StartName
                Timestamp       = "State: $($service.State) | Start: $($service.StartMode)"
                Name            = $service.Name
                Value           = $service.PathName
                SHA1            = $hashes.SHA1
                SHA256          = $hashes.SHA256
                RemediationType = "Service"
                RemediationPath = $service.Name
            }
        }
    } catch {
        Write-Host "[-] Error scanning System Services: $_" -ForegroundColor Red
    }

    # --- 4. STARTUP FOLDERS ---
    Write-Host "[*] Checking Startup Folders..." -ForegroundColor DarkGray
    try {
        $publicStartup = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
        if (Test-Path $publicStartup) {
            $files = Get-ChildItem -Path $publicStartup -File -Force
            foreach ($file in $files) {
                $hashes = Get-FileHashes -filePath $file.FullName
                $results += [PSCustomObject]@{
                    Type            = "Startup Folders"
                    User            = "NT AUTHORITY\SYSTEM (All Users)"
                    Timestamp       = "Created: $($file.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                    Name            = $file.Name
                    Value           = $file.FullName
                    SHA1            = $hashes.SHA1
                    SHA256          = $hashes.SHA256
                    RemediationType = "File"
                    RemediationPath = $file.FullName
                }
            }
        }

        $userProfiles = Get-ChildItem "C:\Users" -Directory -Force
        foreach ($profile in $userProfiles) {
            $userStartup = "$($profile.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
            if (Test-Path $userStartup) {
                $files = Get-ChildItem -Path $userStartup -File -Force
                foreach ($file in $files) {
                    $hashes = Get-FileHashes -filePath $file.FullName
                    $results += [PSCustomObject]@{
                        Type            = "Startup Folders"
                        User            = $profile.Name
                        Timestamp       = "Created: $($file.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                        Name            = $file.Name
                        Value           = $file.FullName
                        SHA1            = $hashes.SHA1
                        SHA256          = $hashes.SHA256
                        RemediationType = "File"
                        RemediationPath = $file.FullName
                    }
                }
            }
        }
    } catch {
        Write-Host "[-] Error scanning Startup Folders: $_" -ForegroundColor Red
    }

    return $results
}

function Search-GlobalKeyword {
    Write-Host "---------------------------------------------------------------" -ForegroundColor DarkCyan
    Write-Host " [+] Enter keyword(s) to hunt for." -ForegroundColor Cyan
    Write-Host "     Single  : OneBrowser" -ForegroundColor DarkGray
    Write-Host "     Multiple: OneBrowser, OB, KitchenCanvas" -ForegroundColor DarkGray
    $keywordInput = Repair-Input (Read-Host " [?] (or Q to cancel)")
    if ($keywordInput -eq 'Q' -or $keywordInput -eq 'q') { return }
    
    Write-Host " [+] Enter directory path to restrict file search" -ForegroundColor Gray
    $pathInput = Repair-Input (Read-Host "     (Leave blank to scan HIGH-VALUE TRIAGE areas: Users, ProgramData, Temp)")
    
    $parsedKeywords = Parse-Keywords -inputString $keywordInput
    if ($parsedKeywords.Count -eq 0) {
        Write-Host "[-] No valid keywords entered." -ForegroundColor Red
        Pause
        return
    }

    $regexPatterns = @()
    foreach ($kw in $parsedKeywords) {
        $basePattern = Convert-WildcardToRegex -pattern $kw
        # Anchor short keywords (under 3 chars, no wildcards) to word boundaries so they only
        # match as a distinct token (e.g. "OB" matches "\OB\" or "OB.exe") rather than as a
        # substring inside unrelated words (e.g. "Job", "Mobile", "Global").
        $cleanKw = $kw -replace '\*|\?', ''
        if ($cleanKw.Length -lt 3 -and $kw -notmatch '\*|\?') {
            $regexPatterns += "\b$basePattern\b"
        } else {
            $regexPatterns += $basePattern
        }
    }
    $regexKeyword = "(" + ($regexPatterns -join '|') + ")"

    Invoke-GlobalHunt -keywords $parsedKeywords -regexPattern $regexKeyword -pathInput $pathInput
}

function Invoke-GlobalHunt {
    param(
        [array]$keywords,
        [string]$regexPattern,
        [string]$pathInput
    )

    Write-Host "`n[*] Initiating Optimized Global Hunt for: $($keywords -join ', ')..." -ForegroundColor Yellow
    $globalResults = [System.Collections.Generic.List[PSCustomObject]]::new()

    # --- 1. OPTIMIZED REGISTRY HUNT (HKLM, Loaded HKU, and Offline HKU) ---
    Write-Host "[*] Scanning Registry Run Keys..." -ForegroundColor Yellow
    try {
        $regKeys = Get-RegistryRunKeys
        foreach ($rk in $regKeys) {
            if ($rk.Name -match $regexPattern -or $rk.Value -match $regexPattern) {
                $resolvedPath = if ($rk.Value) { Extract-FilePath -cmdline $rk.Value } else { $null }
                $hashes = Get-FileHashes -filePath $resolvedPath
                $globalResults.Add([PSCustomObject]@{
                    Type            = "Registry Value Match"
                    User            = $rk.User
                    Timestamp       = "Key: $($rk.Path)"
                    Name            = $rk.Name
                    Value           = "[$($rk.Name)] -> $($rk.Value)"
                    SHA1            = $hashes.SHA1
                    SHA256          = $hashes.SHA256
                    RemediationType = "Registry"
                    RemediationPath = $rk.Path
                })
            }
        }
    } catch {
        Write-Host "[-] Error scanning Registry: $_" -ForegroundColor Red
    }

    # --- 2. SCHEDULED TASKS HUNT ---
    Write-Host "[*] Scanning Scheduled Tasks..." -ForegroundColor Yellow
    $tasks = Get-ScheduledTask
    foreach ($task in $tasks) {
        try {
            $action = ""
            if ($task.Actions -and $task.Actions.Count -gt 0) {
                $act = $task.Actions[0]
                if ($act) {
                    if ($act.PSObject.Properties['Execute']) {
                        $action = ($act.Execute + " " + $act.Arguments).Trim()
                    } elseif ($act.PSObject.Properties['ClassId']) {
                        $action = "COM Handler: " + $act.ClassId
                    } else {
                        $action = $act.ToString()
                    }
                }
            }
            if (-not $action) { $action = "N/A" }

            if ($task.TaskName -match $regexPattern -or $task.TaskPath -match $regexPattern -or $action -match $regexPattern) {
                $taskInfo = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue
                $lastRun = if ($taskInfo -and $taskInfo.LastRunTime) { $taskInfo.LastRunTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "Never" }
                $principal = "SYSTEM / Unknown"
                if ($task.Principal) {
                    if ($task.Principal.UserId) { 
                        $principal = $task.Principal.UserId 
                    } elseif ($task.Principal.GroupId) {
                        $principal = $task.Principal.GroupId
                    }
                }
                
                $resolvedPath = if ($action) { Extract-FilePath -cmdline $action } else { $null }
                $hashes = Get-FileHashes -filePath $resolvedPath

                $globalResults.Add([PSCustomObject]@{
                    Type            = "Scheduled Task Match"
                    User            = $principal
                    Timestamp       = "Last Run: $lastRun"
                    Name            = $task.TaskName
                    Value           = $action
                    SHA1            = $hashes.SHA1
                    SHA256          = $hashes.SHA256
                    RemediationType = "Task"
                    RemediationPath = "$($task.TaskPath.TrimEnd('/'))\$($task.TaskName)"
                })
            }
        } catch {}
    }

    # --- 3. SERVICES HUNT ---
    Write-Host "[*] Scanning System Services..." -ForegroundColor Yellow
    $services = Get-CimInstance Win32_Service
    foreach ($service in $services) {
        if ($service.Name -match $regexPattern -or $service.DisplayName -match $regexPattern -or $service.PathName -match $regexPattern) {
            $resolvedPath = if ($service.PathName) { Extract-FilePath -cmdline $service.PathName } else { $null }
            $hashes = Get-FileHashes -filePath $resolvedPath

            $globalResults.Add([PSCustomObject]@{
                Type            = "Service Match"
                User            = $service.StartName
                Timestamp       = "State: $($service.State)"
                Name            = $service.Name
                Value           = $service.PathName
                SHA1            = $hashes.SHA1
                SHA256          = $hashes.SHA256
                RemediationType = "Service"
                RemediationPath = $service.Name
            })
        }
    }

    # --- 4. INSTALLED PROGRAMS HUNT ---
    Write-Host "[*] Scanning Installed Programs..." -ForegroundColor Yellow
    $uninstallKeys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    # Per-user installs for currently loaded/live hives
    $loadedSidsForApps = @()
    Get-ChildItem HKU: -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-' -and $_.PSChildName -notmatch '_Classes$' } | ForEach-Object {
        $loadedSidsForApps += $_.PSChildName
        $uninstallKeys += "HKU:\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    }

    # Per-user installs for OFFLINE (logged-off) users - mount their NTUSER.DAT temporarily
    $offlineAppHives = @()
    try {
        Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(Public|Default|Default User|All Users)$' } | ForEach-Object {
            $profileName = $_.Name
            # Skip if this user's SID is already covered by a loaded hive
            $alreadyLoaded = $false
            foreach ($sid in $loadedSidsForApps) {
                $pp = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
                if ($pp -and $pp -like "*\$profileName") { $alreadyLoaded = $true }
            }
            if ($alreadyLoaded) { return }

            $ntuserPath = Join-Path $_.FullName "NTUSER.DAT"
            if (-not (Test-Path $ntuserPath)) { return }
            $tempHiveName = "S1_Apps_$profileName"
            if (Test-Path "HKU:\$tempHiveName") { return }
            reg.exe load "HKU\$tempHiveName" "$ntuserPath" 2>&1 | Out-Null
            if (Test-Path "HKU:\$tempHiveName") {
                $offlineAppHives += $tempHiveName
                $uninstallKeys += "HKU:\$tempHiveName\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
            }
        }
    } catch {}

    foreach ($ukPath in $uninstallKeys) {
        Get-ItemProperty -Path $ukPath -ErrorAction SilentlyContinue | ForEach-Object {
            $appEntry = $_
            if (-not $appEntry.DisplayName) { return }
            if ($appEntry.DisplayName -match $regexPattern -or $appEntry.Publisher -match $regexPattern -or $appEntry.InstallLocation -match $regexPattern) {
                $installDate = if ($appEntry.InstallDate -and $appEntry.InstallDate -match '^\d{8}$') {
                    try { [datetime]::ParseExact($appEntry.InstallDate, "yyyyMMdd", $null).ToString("yyyy-MM-dd") } catch { $appEntry.InstallDate }
                } else { "Unknown" }

                $ownerLabel = if ($appEntry.PSPath -match 'HKU:\\(S1_Apps_[^\\]+)\\') {
                    "$($Matches[1] -replace '^S1_Apps_','') (Offline)"
                } elseif ($appEntry.PSPath -match 'HKU:\\(S-1-[0-9\-]+)\\') {
                    Resolve-SidToUsername -sid $Matches[1]
                } else {
                    "All Users (Machine-wide)"
                }

                $globalResults.Add([PSCustomObject]@{
                    Type            = "Installed Program Match"
                    User            = $ownerLabel
                    Timestamp       = "Installed: $installDate"
                    Name            = $appEntry.DisplayName
                    Value           = "Publisher: $($appEntry.Publisher) | Location: $($appEntry.InstallLocation)"
                    SHA1            = "N/A"
                    SHA256          = "N/A"
                    RemediationType = "Uninstall"
                    RemediationPath = $appEntry.PSPath
                })
            }
        }
    }

    # Unload any offline hives we mounted just for this scan - remediation will re-mount on demand if needed
    foreach ($hive in $offlineAppHives) {
        [GC]::Collect(); [GC]::WaitForPendingFinalizers(); Start-Sleep -Milliseconds 200
        reg.exe unload "HKU\$hive" 2>&1 | Out-Null
    }

    # --- 4b. APPX PACKAGE HUNT (Modern/UWP Apps) ---
    # AppX packages (modern/UWP apps) are NOT covered by the classic Uninstall registry keys
    # above - they live in a separate per-user package repository, so they need their own check.
    Write-Host "[*] Scanning AppX/UWP Packages..." -ForegroundColor Yellow
    try {
        Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | ForEach-Object {
            $pkg = $_
            if ($pkg.Name -match $regexPattern -or $pkg.PackageFullName -match $regexPattern -or $pkg.Publisher -match $regexPattern) {
                $installDate = try {
                    (Get-Item $pkg.InstallLocation -ErrorAction Stop).CreationTime.ToString("yyyy-MM-dd HH:mm:ss")
                } catch { "Unknown" }

                # Resolve which user(s) this package is actually registered to via the per-user
                # provisioning list, since -AllUsers only shows what's present, not who owns it
                $ownerSid = $null
                try {
                    $userPkg = Get-AppxPackage -User $pkg.PackageUserInformation[0].UserSecurityId.Sid -Name $pkg.Name -ErrorAction SilentlyContinue
                    if ($userPkg) { $ownerSid = $pkg.PackageUserInformation[0].UserSecurityId.Sid }
                } catch {}
                $ownerLabel = if ($ownerSid) { Resolve-SidToUsername -sid $ownerSid } else { "Unknown User" }

                $globalResults.Add([PSCustomObject]@{
                    Type            = "AppX Package Match"
                    User            = $ownerLabel
                    Timestamp       = "Install location created: $installDate"
                    Name            = $pkg.Name
                    Value           = "Publisher: $($pkg.Publisher) | Version: $($pkg.Version) | Location: $($pkg.InstallLocation)"
                    SHA1            = "N/A"
                    SHA256          = "N/A"
                    RemediationType = "Appx"
                    RemediationPath = "$($pkg.PackageFullName)|$ownerSid"
                })
            }
        }
    } catch {
        Write-Host "[-] Error scanning AppX packages: $_" -ForegroundColor Red
    }

    # --- 5. OPTIMIZED FILE SYSTEM HUNT ---
    $searchPaths = @()
    if ($pathInput) {
        if ($pathInput -eq "C:\Users" -or $pathInput -eq "C:\Users\") {
            $userDirs = Get-ChildItem -Path "C:\Users" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @("All Users", "Default", "Default User", "Public") }
            foreach ($ud in $userDirs) { $searchPaths += $ud.FullName }
            $searchPaths += "C:\Users\Public"
        } else {
            $searchPaths += $pathInput
        }
    } else {
        $userDirs = Get-ChildItem -Path "C:\Users" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @("All Users", "Default", "Default User", "Public") }
        foreach ($ud in $userDirs) { $searchPaths += $ud.FullName }
        $searchPaths += "C:\Users\Public"
        $searchPaths += @("C:\ProgramData", "C:\Windows\Temp", "C:\Temp")

        Write-Host "[*] No path specified. Defaulting to high-value triage areas to prevent system hang." -ForegroundColor DarkGray
    }

    $excludeDirs = @(
        "C:\Windows\WinSxS",
        "C:\Windows\servicing",
        "C:\Windows\System32\DriverStore",
        "C:\Windows\assembly",
        "C:\$Recycle.Bin",
        "C:\Windows\Microsoft.NET"
    )

    Write-Host "[*] Scanning File System (Names only)..." -ForegroundColor Yellow
    $fsFileCount = 0
    $fsDirCount  = 0
    $fsMatchCount = 0

    # Build deduplicated keyword filter list once (strips wildcards, removes dupes, skips too-short)
    $cleanKeywords = @()
    foreach ($kw in $keywords) {
        $ck = $kw -replace '\*', ''
        if ($ck.Length -ge 3 -and $cleanKeywords -notcontains $ck) { $cleanKeywords += $ck }
    }

    # Use a HashSet to avoid scanning/hashing the same file path more than once
    $seenFilePaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($startPath in $searchPaths) {
        if (-not (Test-Path $startPath)) { continue }
        
        $queue = [System.Collections.Generic.Queue[string]]::new()
        $queue.Enqueue($startPath)

        while ($queue.Count -gt 0) {
            $currentPath = $queue.Dequeue()
            if ($excludeDirs -contains $currentPath) { continue }

            $fsDirCount++
            if ($fsDirCount % 200 -eq 0) {
                Write-Host "[*] File scan: $fsDirCount dirs, $fsFileCount files checked, $fsMatchCount matches..." -ForegroundColor DarkGray
            }
            # Collect all files in this directory once, then test against all keywords
            $allFiles = Get-ChildItem -Path $currentPath -File -Force -ErrorAction SilentlyContinue
            $fsFileCount += $allFiles.Count
            foreach ($file in $allFiles) {
                # Skip already-seen paths (prevents duplicate results when multiple keywords match)
                if (-not $seenFilePaths.Add($file.FullName)) { continue }

                # Check if filename matches any keyword
                $matched = $false
                foreach ($ck in $cleanKeywords) {
                    if ($file.Name -like "*$ck*") { $matched = $true; break }
                }
                if (-not $matched) { continue }

                # Secondary regex check for accuracy
                if ($file.Name -notmatch $regexPattern) { continue }

                $fsMatchCount++
                $associatedUser = Get-AssociatedUser -path $file.FullName
                $hashes = Get-FileHashes -filePath $file.FullName
                $globalResults.Add([PSCustomObject]@{
                    Type            = "File Name Match"
                    User            = $associatedUser
                    Timestamp       = "Created: $($file.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) | Modified: $($file.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                    Name            = $file.Name
                    Value           = $file.FullName
                    SHA1            = $hashes.SHA1
                    SHA256          = $hashes.SHA256
                    RemediationType = "File"
                    RemediationPath = $file.FullName
                })
            }

            $subDirs = Get-ChildItem -Path $currentPath -Directory -Force -ErrorAction SilentlyContinue
            foreach ($sd in $subDirs) {
                if ($sd.Attributes -match "ReparsePoint") { continue }

                # Check if folder name itself matches any keyword (e.g. "Web Companion" as a folder)
                if (-not $seenFilePaths.Contains($sd.FullName)) {
                    $folderMatched = $false
                    foreach ($ck in $cleanKeywords) {
                        if ($sd.Name -like "*$ck*") { $folderMatched = $true; break }
                    }
                    # Also check EXACT folder name match against original (unfiltered) keywords -
                    # this catches short but precise IOC folder names (e.g. "OB" for OneBrowser)
                    # that the 3-char minimum above would otherwise skip. Exact match only, no
                    # substring, to avoid noise from short keywords.
                    if (-not $folderMatched) {
                        foreach ($origKw in $keywords) {
                            $origClean = $origKw -replace '\*', ''
                            if ($origClean -and $sd.Name -ieq $origClean) { $folderMatched = $true; break }
                        }
                    }
                    if ($folderMatched -and $sd.Name -match $regexPattern) {
                        $seenFilePaths.Add($sd.FullName) | Out-Null
                        $fsMatchCount++
                        $associatedUser = Get-AssociatedUser -path $sd.FullName
                        $globalResults.Add([PSCustomObject]@{
                            Type            = "Folder Name Match"
                            User            = $associatedUser
                            Timestamp       = "Created: $($sd.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) | Modified: $($sd.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                            Name            = $sd.Name
                            Value           = $sd.FullName
                            SHA1            = "N/A"
                            SHA256          = "N/A"
                            RemediationType = "File"
                            RemediationPath = $sd.FullName
                        })
                    }
                }

                $queue.Enqueue($sd.FullName)
            }
        }
    }

    # --- 6. RUNNING PROCESS HUNT ---
    Write-Host "[*] Scanning Running Processes..." -ForegroundColor Yellow
    try {
        $runningProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
        foreach ($proc in $runningProcs) {
            $procName     = $proc.Name
            $procPath     = $proc.ExecutablePath
            $procCmdLine  = $proc.CommandLine
            $matched      = $false

            if ($procName    -and $procName    -match $regexPattern) { $matched = $true }
            if ($procPath    -and $procPath    -match $regexPattern) { $matched = $true }
            if ($procCmdLine -and $procCmdLine -match $regexPattern) { $matched = $true }

            if ($matched) {
                $procOwner = try {
                    $owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwner -ErrorAction SilentlyContinue
                    if ($owner.Domain -and $owner.User) { "$($owner.Domain)\$($owner.User)" }
                    elseif ($owner.User) { $owner.User }
                    else { "Unknown" }
                } catch { "Unknown" }

                $hashes = Get-FileHashes -filePath $procPath
                $globalResults.Add([PSCustomObject]@{
                    Type            = "Running Process Match"
                    User            = $procOwner
                    Timestamp       = "PID: $($proc.ProcessId)"
                    Name            = $procName
                    Value           = if ($procPath) { $procPath } else { $procCmdLine }
                    SHA1            = $hashes.SHA1
                    SHA256          = $hashes.SHA256
                    RemediationType = "Process"
                    RemediationPath = $proc.ProcessId
                })
            }
        }
    } catch {
        Write-Host "[-] Error scanning processes: $_" -ForegroundColor Red
    }

    # --- 7. EVENT LOG HUNT ---
    Write-Host "[*] Scanning Event Logs (last 7 days)..." -ForegroundColor Yellow

    $logLookback = (Get-Date).AddDays(-7)
    # Capture hunt start time — events at/after this moment are from this script's own execution
    $huntStartTime = Get-Date

    # Define logs and event IDs most relevant to SOC triage
    $eventLogTargets = @(
        @{ Log = "Security";                          IDs = @(4688, 4624, 4625, 4648, 4672, 4698, 4702, 4720, 4732) },
        @{ Log = "System";                            IDs = @(7045, 7036, 7040) },
        @{ Log = "Application";                       IDs = @() },
        @{ Log = "Microsoft-Windows-PowerShell/Operational"; IDs = @(4104) },
        @{ Log = "Microsoft-Windows-Sysmon/Operational";     IDs = @(1, 3, 7, 11, 13) }
    )

    # Friendly descriptions for key event IDs
    $eventDesc = @{
        4688 = "Process Created";       4624 = "Logon Success";         4625 = "Logon Failure"
        4648 = "Explicit Logon";        4672 = "Privileged Logon";      4698 = "Scheduled Task Created"
        4702 = "Scheduled Task Updated";4720 = "User Account Created";  4732 = "User Added to Group"
        7045 = "New Service Installed"; 7036 = "Service State Change";  7040 = "Service Start Type Changed"
        4104 = "PS Script Block";       1    = "Sysmon Process Create";  3    = "Sysmon Network Connect"
        7    = "Sysmon Image Loaded";   11   = "Sysmon File Created";    13   = "Sysmon Registry Set"
    }

    foreach ($target in $eventLogTargets) {
        $logName = $target.Log
        $eventIDs = $target.IDs

        # Skip logs that don't exist on this system
        $logExists = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
        if (-not $logExists) { continue }

        try {
            $filter = @{ LogName = $logName; StartTime = $logLookback }
            if ($eventIDs.Count -gt 0) { $filter['Id'] = $eventIDs }

            $events = Get-WinEvent -FilterHashtable $filter -MaxEvents 5000 -ErrorAction Stop
            Write-Host "[*] $($logName -replace 'Microsoft-Windows-','' -replace '/Operational',''): $($events.Count) events to check..." -ForegroundColor DarkGray

            foreach ($evt in $events) {
                # Render full event message and check against keywords
                $msg = try { $evt.Message } catch { "" }
                if (-not $msg) { $msg = ($evt.Properties | ForEach-Object { $_.Value }) -join " " }

                if (-not ($msg -match $regexPattern)) { continue }

                # Resolve user from event
                $evtUser = "N/A"
                if ($evt.UserId) {
                    $evtUser = Resolve-SidToUsername -sid $evt.UserId.ToString()
                } elseif ($msg -match '(?i)Account Name:\s+(\S+)') {
                    $evtUser = $Matches[1]
                }

                # Skip SentinelOne remote shell operator events
                if ($evtUser -match "(?i)SentinelRSHUser|SentinelOne") { continue }

                # NOTE: Not filtering by SYSTEM/NETWORK SERVICE account here - malicious activity
                # (rogue services, RMM tools) commonly runs under these accounts. Self-noise from
                # this scan is instead excluded by timestamp below.

                # Skip events generated by this script's own execution (same-session PS logs)
                if ($evt.TimeCreated -ge $huntStartTime) { continue }

                $friendlyDesc = if ($eventDesc.ContainsKey($evt.Id)) { $eventDesc[$evt.Id] } else { "Event" }
                $shortLog = $logName -replace 'Microsoft-Windows-','' -replace '/Operational',''

                # Extract the most relevant line from the message that contains the keyword
                $matchLine = ($msg -split "`n" | Where-Object { $_ -match $regexPattern } | Select-Object -First 1)
                $matchLine = if ($matchLine) { $matchLine.Trim() } else { $msg.Substring(0, [Math]::Min(200, $msg.Length)).Trim() }

                $globalResults.Add([PSCustomObject]@{
                    Type            = "Event Log: $shortLog (ID $($evt.Id))"
                    User            = $evtUser
                    Timestamp       = $evt.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                    Name            = "$friendlyDesc (ID $($evt.Id))"
                    Value           = $matchLine
                    SHA1            = "N/A"
                    SHA256          = "N/A"
                    RemediationType = "None"
                    RemediationPath = "N/A"
                })
            }
        } catch {
            # Log not accessible or no events in range  -  skip silently
        }
    }

    # Separate event log results from primary hunt results - event logs tend to be numerous/noisy
    # and are better reviewed on their own page rather than mixed with file/registry/service hits.
    $eventLogResults = @($globalResults | Where-Object { $_.Type -like "Event Log:*" })
    $unorderedPrimary = @($globalResults | Where-Object { $_.Type -notlike "Event Log:*" })

    # Folder matches are discovered during directory traversal, so they can land before or after
    # file matches depending on scan order. Always show Folder Name Match first (files found are
    # usually children of those folders), then keep every other category contiguous in the order
    # it was first found. Built manually rather than with Sort-Object, which isn't guaranteed
    # stable in Windows PowerShell 5.1.
    $primaryResults = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($r in $unorderedPrimary) { if ($r.Type -eq "Folder Name Match") { $primaryResults.Add($r) } }
    foreach ($grp in ($unorderedPrimary | Where-Object { $_.Type -ne "Folder Name Match" } | Group-Object Type)) {
        foreach ($r in $grp.Group) { $primaryResults.Add($r) }
    }

    if ($primaryResults.Count -gt 0) {
        $loopResult = Process-RemediationLoop -items $primaryResults -title "GLOBAL HUNT RESULTS FOR: $($keywords -join ', ')" -showEventLogOption:($eventLogResults.Count -gt 0) -eventLogCount $eventLogResults.Count

        if ($loopResult -eq 'VIEW_EVENT_LOGS') {
            Process-RemediationLoop -items $eventLogResults -title "EVENT LOG MATCHES FOR: $($keywords -join ', ')" -noRemediation
        }
    } elseif ($eventLogResults.Count -gt 0) {
        # No primary results, but event log matches exist - show those directly
        Process-RemediationLoop -items $eventLogResults -title "EVENT LOG MATCHES FOR: $($keywords -join ', ')" -noRemediation
    } else {
        Write-Host "`n[-] No matches found across any system vectors." -ForegroundColor Red
        Pause
    }
}

function Get-PSHistory {
    Write-Host "---------------------------------------------------------------" -ForegroundColor DarkCyan
    Write-Host " [+] Enter Timeframe to query PowerShell Execution History:" -ForegroundColor Cyan
    Write-Host "     Examples:" -ForegroundColor DarkGray
    Write-Host "       5m                      = Past 5 minutes" -ForegroundColor DarkGray
    Write-Host "       1h                      = Past hour" -ForegroundColor DarkGray
    Write-Host "       1D                      = Past day" -ForegroundColor DarkGray
    Write-Host "       11:30 to 15:20          = Today's 24hr range" -ForegroundColor DarkGray
    Write-Host "       6/2/2026 to 6/4/2026    = Date range" -ForegroundColor DarkGray
    Write-Host "       6/4/2026 11:30 to 6/5/2026 6:30" -ForegroundColor DarkGray
    Write-Host ""
    
    $timeInput = Repair-Input (Read-Host " [?] Enter timeframe (or Q to cancel)")
    if ($timeInput -eq 'Q' -or $timeInput -eq 'q') { return }
    if (-not $timeInput) {
        Write-Host "[-] No input provided. Defaulting to past 1 hour." -ForegroundColor Red
        $timeInput = "1h"
    }

    $parsedTime = Parse-Timeframe -inputString $timeInput
    if (-not $parsedTime) {
        Write-Host "[-] ERROR: Could not parse timeframe format. Defaulting to past 1 hour." -ForegroundColor Red
        $parsedTime = Parse-Timeframe -inputString "1h"
    }

    $startTime = $parsedTime.StartTime
    $endTime = $parsedTime.EndTime

    # Build a local SID->username cache from ProfileList registry
    # This resolves domain SIDs even when the DC is unreachable (S1 RTR limitation)
    $sidCache = @{}
    try {
        $profileList = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
        Get-ChildItem $profileList -ErrorAction SilentlyContinue | ForEach-Object {
            $profileSid = $_.PSChildName
            $profilePath = (Get-ItemProperty $_.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
            if ($profilePath) {
                $username = Split-Path $profilePath -Leaf
                $sidCache[$profileSid] = $username
            }
        }
    } catch {}

    Write-Host "`n[*] Querying PowerShell Event Logs..." -ForegroundColor Yellow
    Write-Host "    Range: $($startTime.ToString('yyyy-MM-dd HH:mm:ss')) to $($endTime.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor DarkGray
    [Console]::Out.Flush()
    
    $events = $null
    $allEvents = [System.Collections.Generic.List[object]]::new()

    # Source 1: Script Block Logging (ID 4104) - full script content
    Write-Host "    Checking Script Block Logging (4104)..." -ForegroundColor DarkGray
    [Console]::Out.Flush()
    try {
        $filter = @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; ID = 4104; StartTime = $startTime; EndTime = $endTime }
        $evts = Get-WinEvent -FilterHashtable $filter -MaxEvents 1000 -ErrorAction Stop
        foreach ($e in $evts) { $allEvents.Add($e) }
        Write-Host "    [+] Script Block Logging (4104): $($evts.Count) events" -ForegroundColor DarkGray
        [Console]::Out.Flush()
    } catch {}

    # Source 2: Module Logging (ID 4103) - cmdlet-level detail, active even without script block logging
    Write-Host "    Checking Module Logging (4103)..." -ForegroundColor DarkGray
    [Console]::Out.Flush()
    try {
        $filter = @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; ID = 4103; StartTime = $startTime; EndTime = $endTime }
        $evts = Get-WinEvent -FilterHashtable $filter -MaxEvents 500 -ErrorAction Stop
        foreach ($e in $evts) { $allEvents.Add($e) }
        Write-Host "    [+] Module Logging (4103): $($evts.Count) events" -ForegroundColor DarkGray
        [Console]::Out.Flush()
    } catch {}

    # Sort all events by time descending
    $events = if ($allEvents.Count -gt 0) { $allEvents | Sort-Object TimeCreated -Descending } else { $null }
    
    # Deduplicate - same timestamp + same user could produce events across multiple logs
    $seenKeys = [System.Collections.Generic.HashSet[string]]::new()
    $eventsDeduped = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $events) {
        # Key: rounded to nearest second + event ID + SID
        $key = "$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))_$($e.Id)_$($e.UserId)"
        if ($seenKeys.Add($key)) { $eventsDeduped.Add($e) }
    }
    $events = $eventsDeduped
    
    $results = @()

    if ($events) {
        foreach ($event in $events) {
            # Extract SID string from the SecurityIdentifier object before resolving
            $sidString = if ($event.UserId) { $event.UserId.ToString() } else { $null }
            # Check local ProfileList cache first (works offline, no DC needed)
            $resolvedUser = if ($sidString -and $sidCache.ContainsKey($sidString)) {
                $sidCache[$sidString]
            } elseif ($sidString) {
                Resolve-SidToUsername -sid $sidString
            } else {
                "Unknown"
            }
            
            # Skip SentinelOne remote shell operator activity
            if ($resolvedUser -match "(?i)SentinelRSHUser|SentinelOne") { continue }

            # NOTE: We do NOT filter by account (SYSTEM/systemprofile/NETWORK SERVICE) here.
            # Legitimate attacker activity (e.g. a rogue RMM tool executing PowerShell) commonly
            # runs under these same SYSTEM-level accounts, so filtering by account would create
            # a blind spot. Riposte's own self-noise is instead filtered below by content pattern
            # (its own function definitions, banner text, etc.) which is precise rather than broad.

            # Extract script block content based on event ID
            $scriptBlock = ""
            switch ($event.Id) {
                4104 {
                    # Script Block Logging - full script content in Properties[2]
                    $scriptBlock = $event.Properties[2].Value
                }
                4103 {
                    # Module Logging - command name and parameters in message
                    $msg = try { $event.Message } catch { "" }
                    $cmdLine = if ($msg -match 'CommandName=(.+?)[\r\n]') { $Matches[1].Trim() } else { "" }
                    $params  = if ($msg -match 'CommandLine=(.+?)[\r\n]') { $Matches[1].Trim() } else { "" }
                    $scriptBlock = if ($params) { "$cmdLine $params" } else { $cmdLine }
                }
                default { $scriptBlock = try { $event.Properties[2].Value } catch { $event.Message } }
            }

            # Filter known-benign noisy script blocks
            $noisePatterns = @(
                '__PSScriptPolicyTest',                                 # PS execution policy test - only created by PowerShell itself
                'Microsoft\.PowerShell\.Cmdletization\.Cim',            # CIM auto-generated cmdlet wrappers
                '\[Microsoft\.PowerShell\.Cmdletization\.Generated\]',  # Generated CIM module tag
                'root/standardcimv2/MSFT_',                             # Windows CIM class module loads
                '__cmdletization_BindCommonParameters',                 # CIM module boilerplate function
                'function Get-RunMRU',                                  # Riposte own execution
                'function Get-Persistence',                             # Riposte own execution
                'function Get-RMMHunt',                                 # Riposte own execution
                'function Show-Menu',                                   # Riposte own execution
                'function Process-RemediationLoop',                     # Riposte own execution
                'Contre-attaque\. Traque\. Neutralise\.',               # Riposte banner
                'Set-Alias gcls -Value Get-CimClass',                  # Riposte alias setup
                'while \(\$true\) \{.*Show-Menu'                       # Riposte main loop
            )
            $isNoise = $false
            foreach ($pattern in $noisePatterns) {
                if ($scriptBlock -match $pattern) { $isNoise = $true; break }
            }
            if ($isNoise) { continue }
            if ($scriptBlock.Trim().Length -lt 10) { continue }

            $results += [PSCustomObject]@{
                Time        = $event.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                User        = $resolvedUser
                ScriptBlock = $scriptBlock
            }
        }
        
        # --- POWERSHELL HISTORY PAGING LOOP (5 events per page) ---
        $pageSize = 5
        $currentPage = 0
        $totalPages = [Math]::Ceiling($results.Count / $pageSize)
        $loop = $true
        
        if ($results.Count -eq 0) {
            Show-Banner
            Write-Host "===============================================================" -ForegroundColor DarkCyan
            Write-Host "  POWERSHELL EXECUTION HISTORY" -ForegroundColor Yellow
            Write-Host "===============================================================" -ForegroundColor DarkCyan
            Write-Host "`n[*] Events were found in the selected timeframe but all were" -ForegroundColor Yellow
            Write-Host "    filtered out (SYSTEM, service accounts, S1 operator)." -ForegroundColor Yellow
            Write-Host "    No user-context PowerShell activity in this window." -ForegroundColor DarkGray
            Write-Host ""
            Pause
            return
        }

        while ($loop -and $results.Count -gt 0) {
            Show-Banner
            Write-Host "===============================================================" -ForegroundColor DarkCyan
            Write-Host "  POWERSHELL EXECUTION HISTORY" -ForegroundColor Yellow
            Write-Host "  Range: $($startTime.ToString('yyyy-MM-dd HH:mm:ss')) to $($endTime.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor DarkGray
            Write-Host "===============================================================" -ForegroundColor DarkCyan
            Write-Host "  Total Events: $($results.Count) | Page $($currentPage + 1) of $totalPages" -ForegroundColor DarkGray
            Write-Host "===============================================================" -ForegroundColor DarkCyan
            
            $startIndex = $currentPage * $pageSize
            $endIndex = [Math]::Min(($startIndex + $pageSize - 1), ($results.Count - 1))
            $pageEvents = $results[$startIndex..$endIndex]
            
            foreach ($res in $pageEvents) {
                Write-Host " [+] Timestamp : $($res.Time)" -ForegroundColor Cyan
                Write-Host "     User      : $($res.User)" -ForegroundColor Yellow
                Write-Host "     Command   :" -ForegroundColor White

                $fullScript  = $res.ScriptBlock
                $charLimit   = 500
                $truncated   = $fullScript.Length -gt $charLimit
                $displayText = if ($truncated) { $fullScript.Substring(0, $charLimit) } else { $fullScript }

                $scriptLines = $displayText -split "`r?`n" | Where-Object { $_.Trim() }
                foreach ($line in $scriptLines) {
                    Write-Host "       $line" -ForegroundColor Green
                }

                if ($truncated) {
                    $remaining = $fullScript.Length - $charLimit
                    Write-Host ""
                    Write-Host "       [... $remaining additional characters not displayed]" -ForegroundColor Yellow
                    Write-Host "       Script block exceeds 500 characters. To view in full, run:" -ForegroundColor DarkGray
                    Write-Host "       Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} | Where-Object { `$_.TimeCreated -ge [datetime]'$($res.Time)' -and `$_.TimeCreated -le [datetime]'$($res.Time)'.AddSeconds(1) } | Select-Object -ExpandProperty Message" -ForegroundColor Cyan
                }

                Write-Host " ---------------------------------------------------" -ForegroundColor DarkGray
                [Console]::Out.Flush()
            }
            
            Write-Host "`n---------------------------------------------------------------" -ForegroundColor DarkCyan
            Write-Host "  Navigation: [N] Next Page | [P] Previous Page | [R] Return to Menu" -ForegroundColor Cyan
            Write-Host "---------------------------------------------------------------" -ForegroundColor DarkCyan
            $navChoice = Repair-Input (Read-Host " [+] Select Option")
            
            if ($navChoice -eq 'R' -or $navChoice -eq 'r' -or -not $navChoice) {
                $loop = $false
                return
            }
            if ($navChoice -eq 'N' -or $navChoice -eq 'n') {
                if ($currentPage -lt ($totalPages - 1)) { $currentPage++ }
                continue
            }
            if ($navChoice -eq 'P' -or $navChoice -eq 'p') {
                if ($currentPage -gt 0) { $currentPage-- }
                continue
            }
        }
    } else {
        Show-Banner
        Write-Host "===============================================================" -ForegroundColor DarkCyan
        Write-Host "  POWERSHELL EXECUTION HISTORY" -ForegroundColor Yellow
        Write-Host "===============================================================" -ForegroundColor DarkCyan
        Write-Host "`n[-] No events found in the selected timeframe." -ForegroundColor Red
        Write-Host "    This may mean:" -ForegroundColor DarkGray
        Write-Host "      - No PowerShell activity occurred in this window" -ForegroundColor DarkGray
        Write-Host "      - Script Block Logging (Event ID 4104) is not enabled" -ForegroundColor DarkGray
        Write-Host "      - The event log has been cleared" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "[*] Falling back to current user PSReadLine history..." -ForegroundColor Yellow
        $historyPath = (Get-PSReadLineOption).HistorySavePath
        if (Test-Path $historyPath) {
            $fileInfo = Get-Item $historyPath
            
            Show-Banner
            Write-Host "===============================================================" -ForegroundColor DarkCyan
            Write-Host "  PSREADLINE HISTORY (LAST 50 COMMANDS)" -ForegroundColor Yellow
            Write-Host "  File Created : $($fileInfo.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor DarkGray
            Write-Host "  File Modified: $($fileInfo.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor DarkGray
            Write-Host "===============================================================" -ForegroundColor DarkCyan
            Write-Host " ---------------------------------------------------" -ForegroundColor DarkGray
            
            $historyContent = Get-Content $historyPath | Select-Object -Last 50
            foreach ($cmd in $historyContent) {
                if ($cmd.Trim()) {
                    Write-Host " [+] Command   : " -NoNewline -ForegroundColor Cyan
                    Write-Host "$($cmd.Trim())" -ForegroundColor Green
                    Write-Host " ---------------------------------------------------" -ForegroundColor DarkGray
                }
            }
            Pause
        } else {
            Write-Host "[-] PSReadLine history file not found." -ForegroundColor Red
            Write-Host "    No PowerShell history available for this user." -ForegroundColor DarkGray
            Write-Host ""
            Pause
        }
    }
}

function Invoke-EventLogSearch {
    param(
        [hashtable]$parsedTime,
        [array]$keywords,
        [string]$regexPattern
    )
    $huntStartTime = Get-Date
    # Build local SID->username cache from ProfileList (resolves domain SIDs without DC)
    $sidCache = @{}
    try {
        Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -ErrorAction SilentlyContinue | ForEach-Object {
            $pp = (Get-ItemProperty $_.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
            if ($pp) { $sidCache[$_.PSChildName] = (Split-Path $pp -Leaf) }
        }
    } catch {}

    $results = [System.Collections.Generic.List[PSCustomObject]]::new()

    # Event log targets with friendly descriptions
    $eventLogTargets = @(
        @{ Log = "Security"; IDs = @(4624, 4625, 4634, 4647, 4648, 4672, 4673, 4688, 4698, 4702, 4720, 4722, 4724, 4726, 4732, 4740, 4756) },
        @{ Log = "System";   IDs = @(7045, 7036, 7040, 104) },
        @{ Log = "Application"; IDs = @() },
        @{ Log = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"; IDs = @(21, 23, 24, 25) },
        @{ Log = "Microsoft-Windows-TaskScheduler/Operational"; IDs = @(106, 140, 141, 200, 201) },
        @{ Log = "Microsoft-Windows-PowerShell/Operational"; IDs = @(4104) },
        @{ Log = "Microsoft-Windows-WinRM/Operational"; IDs = @(91, 142, 168, 169) },
        @{ Log = "Microsoft-Windows-Sysmon/Operational"; IDs = @(1, 3, 7, 11, 12, 13) },
        @{ Log = "ScreenConnect"; IDs = @() }
    )

    $eventDesc = @{
        4624 = "Logon Success";          4625 = "Logon Failure";           4634 = "Logoff"
        4647 = "User Initiated Logoff";  4648 = "Explicit Logon";          4672 = "Privileged Logon"
        4673 = "Privileged Service";     4688 = "Process Created";         4698 = "Scheduled Task Created"
        4702 = "Scheduled Task Updated"; 4720 = "Account Created";         4722 = "Account Enabled"
        4724 = "Password Reset";         4726 = "Account Deleted";         4732 = "Added to Group"
        4740 = "Account Locked Out";     4756 = "Added to Global Group"
        7045 = "New Service Installed";  7036 = "Service State Change";    7040 = "Service Start Type Changed"
        104  = "Event Log Cleared"
        21   = "RDP Session Logon";      23   = "RDP Session Logoff";      24   = "RDP Session Disconnect"
        25   = "RDP Session Reconnect"
        106  = "Task Registered";        140  = "Task Not Started";        141  = "Task Removed"
        200  = "Task Action Started";    201  = "Task Action Completed"
        4104 = "PS Script Block"
        91   = "WinRM Session Created";  142  = "WinRM Connect Failed";    168  = "WinRM Auth Attempt"
        169  = "WinRM Auth Success"
        1    = "Sysmon Process Create";  3    = "Sysmon Network Connect";  7    = "Sysmon Image Load"
        11   = "Sysmon File Created";    12   = "Sysmon Registry Create";  13   = "Sysmon Registry Set"
        1000 = "Application Error/Crash"; 1001 = "App Crash Report"
        1033 = "MSI Product Installed";  1034 = "MSI Product Removed";     1035 = "MSI Product Reconfigured"
        1040 = "MSI Transaction Start";  1042 = "MSI Transaction End";     11707 = "MSI Install Success"
        11708 = "MSI Install Failed";    11724 = "MSI Product Removed";    11728 = "MSI Config Change"
    }

    foreach ($target in $eventLogTargets) {
        $logName = $target.Log
        $logExists = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
        if (-not $logExists) { continue }

        $shortLog = $logName -replace 'Microsoft-Windows-','' -replace '/Operational','' -replace '/Admin',''
        Write-Host "[*] Scanning $shortLog..." -ForegroundColor DarkGray

        try {
            $filter = @{ LogName = $logName; StartTime = $parsedTime.StartTime; EndTime = $parsedTime.EndTime }
            if ($target.IDs.Count -gt 0) { $filter['Id'] = $target.IDs }

            $events = Get-WinEvent -FilterHashtable $filter -MaxEvents 10000 -ErrorAction Stop
            if ($events.Count -eq 10000) { Write-Host "  [!] WARNING: $shortLog hit the 10,000 event cap - results may be incomplete." -ForegroundColor Red }

            foreach ($evt in $events) {
                if ($evt.TimeCreated -ge $huntStartTime) { continue }

                $msg = try { $evt.Message } catch { "" }
                if (-not $msg) { $msg = ($evt.Properties | ForEach-Object { $_.Value }) -join " " }
                if (-not ($msg -match $regexPattern)) { continue }

                # Resolve user - check local ProfileList cache first (no DC needed)
                $evtUser = "N/A"
                if ($evt.UserId) {
                    $sidStr = $evt.UserId.ToString()
                    $evtUser = if ($sidCache.ContainsKey($sidStr)) { $sidCache[$sidStr] } else { Resolve-SidToUsername -sid $sidStr }
                } elseif ($msg -match '(?i)Account Name:\s+(\S+)') {
                    $evtUser = $Matches[1]
                } elseif ($msg -match '(?i)User Name:\s+(\S+)') {
                    $evtUser = $Matches[1]
                }
                if ($evtUser -match "(?i)SentinelRSHUser|SentinelOne") { continue }

                $friendlyDesc = if ($eventDesc.ContainsKey($evt.Id)) { $eventDesc[$evt.Id] } else { "Event ID $($evt.Id)" }

                # Extract structured detail based on event ID
                $detail = switch ($evt.Id) {

                    # Logon success
                    4624 {
                        $logonType = if ($msg -match 'Logon Type:\s+(\d+)') { $Matches[1] } else { "?" }
                        $logonTypes = @{'2'='Interactive';'3'='Network';'4'='Batch';'5'='Service';'7'='Unlock';'8'='NetworkCleartext';'10'='RemoteInteractive';'11'='CachedInteractive'}
                        $logonTypeName = if ($logonTypes.ContainsKey($logonType)) { $logonTypes[$logonType] } else { "Type $logonType" }
                        $srcIP = if ($msg -match 'Source Network Address:\s+(\S+)') { $Matches[1] } else { "-" }
                        $srcHost = if ($msg -match 'Workstation Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        $acct = if ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Logon: $logonTypeName | Account: $acct | Source IP: $srcIP | Source Host: $srcHost"
                    }

                    # Logon failure
                    4625 {
                        $reason = if ($msg -match 'Failure Reason:\s+(.+)') { $Matches[1].Trim() } else { "?" }
                        $srcIP = if ($msg -match 'Source Network Address:\s+(\S+)') { $Matches[1] } else { "-" }
                        $acct = if ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Failed Account: $acct | Reason: $reason | Source IP: $srcIP"
                    }

                    # Account locked out
                    4740 {
                        $acct = if ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        $caller = if ($msg -match 'Caller Computer Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Locked Account: $acct | From: $caller"
                    }

                    # Explicit logon / RDP
                    { $_ -in @(4648, 21, 23, 24, 25) } {
                        $acct = if ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        $srcIP = if ($msg -match 'Source Network Address:\s+(\S+)') { $Matches[1] } else { "-" }
                        $session = if ($msg -match 'Session ID:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Account: $acct | Source IP: $srcIP | Session: $session"
                    }

                    # Process created
                    4688 {
                        $proc = if ($msg -match 'New Process Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $cmdline = if ($msg -match 'Process Command Line:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $parentFull = if ($msg -match 'Creator Process Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        if ($cmdline.Length -gt 200) {
                            $cut = $cmdline.Substring(0, 200)
                            $lastSpace = $cut.LastIndexOf(' ')
                            $cmdline = $(if ($lastSpace -gt 100) { $cut.Substring(0, $lastSpace) } else { $cut }) + "..."
                        }
                        $parentName = if ($parentFull -ne "-") { [System.IO.Path]::GetFileName($parentFull) } else { "-" }
                        "Process: $proc | CommandLine: $cmdline | Parent: $parentName"
                    }

                    # New service installed
                    7045 {
                        $svcName = if ($msg -match 'Service Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $svcFile = if ($msg -match 'Service File Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $svcType = if ($msg -match 'Service Type:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $svcAcct = if ($msg -match 'Service Account:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        "Service: $svcName | Path: $svcFile | Type: $svcType | Account: $svcAcct"
                    }

                    # Service state change
                    7036 {
                        $svcName = if ($msg -match "'(.+)'") { $Matches[1] } else { "-" }
                        $state = if ($msg -match 'entered the (\S+) state') { $Matches[1] } else { "-" }
                        "Service: $svcName | New State: $state"
                    }

                    # Scheduled task created/updated
                    { $_ -in @(4698, 4702, 106, 141, 200, 201) } {
                        $taskName = if ($msg -match 'Task Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $acct = if ($msg -match 'Subject:\s*\r?\n\s+Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Task: $taskName | Account: $acct"
                    }

                    # Account created/deleted/modified
                    { $_ -in @(4720, 4722, 4724, 4726, 4732, 4756) } {
                        $targetAcct = if ($msg -match 'Target Account.*?Account Name:\s+(\S+)') { $Matches[1] } elseif ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        $callerAcct = if ($msg -match 'Subject.*?Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Target Account: $targetAcct | Performed By: $callerAcct"
                    }

                    # PowerShell script block
                    4104 {
                        $scriptText = if ($msg -match 'ScriptBlock Text:\s*\r?\n(.+?)(?:\r?\n|$)') { $Matches[1].Trim() } else {
                            ($msg -split "`n" | Where-Object { $_ -match $regexPattern } | Select-Object -First 1).Trim()
                        }
                        if ($scriptText.Length -gt 200) { $scriptText = $scriptText.Substring(0, 200) + "..." }
                        "Script: $scriptText"
                    }

                    # Sysmon process create
                    1 {
                        $image = if ($msg -match 'Image:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $cmdline = if ($msg -match 'CommandLine:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $parentFull = if ($msg -match 'ParentImage:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        # Trim CommandLine at 200 chars on a word boundary
                        if ($cmdline.Length -gt 200) {
                            $cut = $cmdline.Substring(0, 200)
                            $lastSpace = $cut.LastIndexOf(' ')
                            $cmdline = $(if ($lastSpace -gt 100) { $cut.Substring(0, $lastSpace) } else { $cut }) + "..."
                        }
                        # Show only filename for parent to keep it readable
                        $parentName = if ($parentFull -ne "-") { [System.IO.Path]::GetFileName($parentFull) } else { "-" }
                        "Image: $image | CommandLine: $cmdline | Parent: $parentName"
                    }

                    # Sysmon network connect
                    3 {
                        $image = if ($msg -match 'Image:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $destIP = if ($msg -match 'DestinationIp:\s+(\S+)') { $Matches[1] } else { "-" }
                        $destPort = if ($msg -match 'DestinationPort:\s+(\S+)') { $Matches[1] } else { "-" }
                        $destHost = if ($msg -match 'DestinationHostname:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Process: $image | Dest: $destHost ($destIP`:$destPort)"
                    }

                    # Sysmon file created
                    11 {
                        $image = if ($msg -match 'Image:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $target = if ($msg -match 'TargetFilename:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        "Process: $image | File Created: $target"
                    }

                    # Sysmon registry
                    { $_ -in @(12, 13) } {
                        $image = if ($msg -match 'Image:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $target = if ($msg -match 'TargetObject:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $details = if ($msg -match 'Details:\s+(.+)') { $Matches[1].Trim() } else { "" }
                        "Process: $image | Key: $target$(if ($details) { " | Value: $details" })"
                    }

                    # Event log cleared
                    104 {
                        $channel = if ($msg -match 'Log Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $acct = if ($msg -match 'Subject:\s*\r?\n\s+Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Log Cleared: $channel | By: $acct"
                    }

                    # WinRM remote session events
                    { $_ -in @(91, 142, 168, 169) } {
                        $msg2    = try { $evt.Message } catch { "" }
                        $srcIP   = if ($msg2 -match '(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})') { $Matches[1] } else { "-" }
                        $account = if ($msg2 -match 'User:\s+(\S+)') { $Matches[1] } elseif ($msg2 -match 'account[^:]*:\s+(\S+)') { $Matches[1] } else { "-" }
                        $scheme  = if ($msg2 -match 'Authentication Scheme:\s*(\S+)') { $Matches[1] } elseif ($msg2 -match 'auth.*?scheme[^:]*:\s*(\S+)') { $Matches[1] } else { "-" }
                        "Source IP: $srcIP | Account: $account | Auth: $scheme"
                    }

                    # Default - pull the matching keyword line
                    default {
                        $matchLine = ($msg -split "`n" | Where-Object { $_ -match $regexPattern } | Select-Object -First 1)
                        if ($matchLine) { $matchLine.Trim() } else { $msg.Substring(0, [Math]::Min(250, $msg.Length)).Trim() }
                    }
                }

                $results.Add([PSCustomObject]@{
                    Type            = "Event: $shortLog"
                    User            = $evtUser
                    Timestamp       = $evt.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                    Name            = "$friendlyDesc (ID $($evt.Id))"
                    Value           = $detail
                    SHA1            = "N/A"
                    SHA256          = "N/A"
                    RemediationType = "None"
                    RemediationPath = "N/A"
                })
            }
        } catch { }
    }

    # Collapse repeated MSI Reconfigured (1035) events for the same product into one summary entry
    if ($results.Count -gt 0) {
        $msiReconfig = $results | Where-Object { $_.Name -like "*MSI Product Reconfigured*" }
        $otherResults = $results | Where-Object { $_.Name -notlike "*MSI Product Reconfigured*" }
        if ($msiReconfig.Count -gt 1) {
            $groups = $msiReconfig | Group-Object { $_.Value -replace '\d{2}:\d{2}:\d{2}', '' }
            $collapsed = [System.Collections.Generic.List[PSCustomObject]]::new()
            foreach ($g in $groups) {
                if ($g.Count -eq 1) { $collapsed.Add($g.Group[0]); continue }
                $sorted = $g.Group | Sort-Object Timestamp
                $first = $sorted[0]; $last = $sorted[-1]
                $collapsed.Add([PSCustomObject]@{
                    Type            = $first.Type
                    User            = $first.User
                    Timestamp       = "$($last.Timestamp)  (repeated $($g.Count)x, earliest: $($first.Timestamp))"
                    Name            = $first.Name
                    Value           = $first.Value
                    SHA1            = "N/A"; SHA256 = "N/A"
                    RemediationType = "None"; RemediationPath = "N/A"
                })
            }
            $results = [System.Collections.Generic.List[PSCustomObject]]::new()
            foreach ($r in $otherResults) { $results.Add($r) }
            foreach ($r in $collapsed) { $results.Add($r) }
        }
    }

    if ($results.Count -gt 0) {
        Process-RemediationLoop -items $results -title "EVENT LOG SEARCH: $($keywords -join ', ')"
    } else {
        Write-Host "`n[-] No matching events found in the selected timeframe." -ForegroundColor Red
        Pause
    }
}


function Get-EventLogSearch {
    Show-Banner
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "  BROAD EVENT LOG SEARCH" -ForegroundColor Yellow
    Write-Host "  Logons, services, RDP, tasks, software, PowerShell" -ForegroundColor DarkGray
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host ""
    Write-Host "  Timeframe examples: 30m, 1h, 6h, 1d, 7d, or date ranges" -ForegroundColor DarkGray
    $timeInput = Repair-Input (Read-Host " [?] Enter timeframe (or Q to cancel)")
    if ($timeInput -eq 'Q' -or $timeInput -eq 'q') { return }
    if (-not $timeInput) { $timeInput = "24h" }

    $parsedTime = Parse-Timeframe -inputString $timeInput
    if (-not $parsedTime -or -not $parsedTime.StartTime) {
        Write-Host "[-] Invalid timeframe. Defaulting to last 24 hours." -ForegroundColor Yellow
        $parsedTime = @{ StartTime = (Get-Date).AddHours(-24); EndTime = Get-Date }
    }

    Write-Host ""
    Write-Host "  Enter keyword(s) to search event messages." -ForegroundColor DarkGray
    Write-Host "     Single  : ScreenConnect" -ForegroundColor DarkGray
    Write-Host "     Multiple: ScreenConnect, bob.smith, AnyDesk" -ForegroundColor DarkGray
    $keywordInput = Repair-Input (Read-Host " [?] Keywords (or Q to cancel)")
    if ($keywordInput -eq 'Q' -or $keywordInput -eq 'q') { return }

    $keywords = Parse-Keywords -inputString $keywordInput
    if ($keywords.Count -eq 0) {
        Write-Host "[-] No keywords entered." -ForegroundColor Red
        Pause
        return
    }

    # Build regex pattern from keywords
    $regexPatterns = @()
    foreach ($kw in $keywords) { $regexPatterns += Convert-WildcardToRegex -pattern $kw }
    $regexPattern = "(" + ($regexPatterns -join '|') + ")"

    Write-Host ""
    Write-Host "[*] Searching event logs from $($parsedTime.StartTime.ToString('yyyy-MM-dd HH:mm:ss')) to $($parsedTime.EndTime.ToString('yyyy-MM-dd HH:mm:ss'))..." -ForegroundColor Yellow

    # Build local SID->username cache from ProfileList (resolves domain SIDs without DC)
    $sidCache = @{}
    try {
        Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -ErrorAction SilentlyContinue | ForEach-Object {
            $pp = (Get-ItemProperty $_.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
            if ($pp) { $sidCache[$_.PSChildName] = (Split-Path $pp -Leaf) }
        }
    } catch {}

    $results = [System.Collections.Generic.List[PSCustomObject]]::new()
    $huntStartTime = Get-Date

    # Event log targets with friendly descriptions
    $eventLogTargets = @(
        @{ Log = "Security"; IDs = @(4624, 4625, 4634, 4647, 4648, 4672, 4673, 4688, 4698, 4702, 4720, 4722, 4724, 4726, 4732, 4740, 4756) },
        @{ Log = "System";   IDs = @(7045, 7036, 7040, 104) },
        @{ Log = "Application"; IDs = @() },
        @{ Log = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"; IDs = @(21, 23, 24, 25) },
        @{ Log = "Microsoft-Windows-TaskScheduler/Operational"; IDs = @(106, 140, 141, 200, 201) },
        @{ Log = "Microsoft-Windows-PowerShell/Operational"; IDs = @(4104) },
        @{ Log = "Microsoft-Windows-WinRM/Operational"; IDs = @(91, 142, 168, 169) },
        @{ Log = "Microsoft-Windows-Sysmon/Operational"; IDs = @(1, 3, 7, 11, 12, 13) },
        @{ Log = "ScreenConnect"; IDs = @() }
    )

    $eventDesc = @{
        4624 = "Logon Success";          4625 = "Logon Failure";           4634 = "Logoff"
        4647 = "User Initiated Logoff";  4648 = "Explicit Logon";          4672 = "Privileged Logon"
        4673 = "Privileged Service";     4688 = "Process Created";         4698 = "Scheduled Task Created"
        4702 = "Scheduled Task Updated"; 4720 = "Account Created";         4722 = "Account Enabled"
        4724 = "Password Reset";         4726 = "Account Deleted";         4732 = "Added to Group"
        4740 = "Account Locked Out";     4756 = "Added to Global Group"
        7045 = "New Service Installed";  7036 = "Service State Change";    7040 = "Service Start Type Changed"
        104  = "Event Log Cleared"
        21   = "RDP Session Logon";      23   = "RDP Session Logoff";      24   = "RDP Session Disconnect"
        25   = "RDP Session Reconnect"
        106  = "Task Registered";        140  = "Task Not Started";        141  = "Task Removed"
        200  = "Task Action Started";    201  = "Task Action Completed"
        4104 = "PS Script Block"
        91   = "WinRM Session Created";  142  = "WinRM Connect Failed";    168  = "WinRM Auth Attempt"
        169  = "WinRM Auth Success"
        1    = "Sysmon Process Create";  3    = "Sysmon Network Connect";  7    = "Sysmon Image Load"
        11   = "Sysmon File Created";    12   = "Sysmon Registry Create";  13   = "Sysmon Registry Set"
        1000 = "Application Error/Crash"; 1001 = "App Crash Report"
        1033 = "MSI Product Installed";  1034 = "MSI Product Removed";     1035 = "MSI Product Reconfigured"
        1040 = "MSI Transaction Start";  1042 = "MSI Transaction End";     11707 = "MSI Install Success"
        11708 = "MSI Install Failed";    11724 = "MSI Product Removed";    11728 = "MSI Config Change"
    }

    foreach ($target in $eventLogTargets) {
        $logName = $target.Log
        $logExists = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
        if (-not $logExists) { continue }

        $shortLog = $logName -replace 'Microsoft-Windows-','' -replace '/Operational','' -replace '/Admin',''
        Write-Host "[*] Scanning $shortLog..." -ForegroundColor DarkGray

        try {
            $filter = @{ LogName = $logName; StartTime = $parsedTime.StartTime; EndTime = $parsedTime.EndTime }
            if ($target.IDs.Count -gt 0) { $filter['Id'] = $target.IDs }

            $events = Get-WinEvent -FilterHashtable $filter -MaxEvents 10000 -ErrorAction Stop
            if ($events.Count -eq 10000) { Write-Host "  [!] WARNING: $shortLog hit the 10,000 event cap - results may be incomplete." -ForegroundColor Red }

            foreach ($evt in $events) {
                if ($evt.TimeCreated -ge $huntStartTime) { continue }

                $msg = try { $evt.Message } catch { "" }
                if (-not $msg) { $msg = ($evt.Properties | ForEach-Object { $_.Value }) -join " " }
                if (-not ($msg -match $regexPattern)) { continue }

                # Resolve user - check local ProfileList cache first (no DC needed)
                $evtUser = "N/A"
                if ($evt.UserId) {
                    $sidStr = $evt.UserId.ToString()
                    $evtUser = if ($sidCache.ContainsKey($sidStr)) { $sidCache[$sidStr] } else { Resolve-SidToUsername -sid $sidStr }
                } elseif ($msg -match '(?i)Account Name:\s+(\S+)') {
                    $evtUser = $Matches[1]
                } elseif ($msg -match '(?i)User Name:\s+(\S+)') {
                    $evtUser = $Matches[1]
                }
                if ($evtUser -match "(?i)SentinelRSHUser|SentinelOne") { continue }

                $friendlyDesc = if ($eventDesc.ContainsKey($evt.Id)) { $eventDesc[$evt.Id] } else { "Event ID $($evt.Id)" }

                # Extract structured detail based on event ID
                $detail = switch ($evt.Id) {

                    # Logon success
                    4624 {
                        $logonType = if ($msg -match 'Logon Type:\s+(\d+)') { $Matches[1] } else { "?" }
                        $logonTypes = @{'2'='Interactive';'3'='Network';'4'='Batch';'5'='Service';'7'='Unlock';'8'='NetworkCleartext';'10'='RemoteInteractive';'11'='CachedInteractive'}
                        $logonTypeName = if ($logonTypes.ContainsKey($logonType)) { $logonTypes[$logonType] } else { "Type $logonType" }
                        $srcIP = if ($msg -match 'Source Network Address:\s+(\S+)') { $Matches[1] } else { "-" }
                        $srcHost = if ($msg -match 'Workstation Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        $acct = if ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Logon: $logonTypeName | Account: $acct | Source IP: $srcIP | Source Host: $srcHost"
                    }

                    # Logon failure
                    4625 {
                        $reason = if ($msg -match 'Failure Reason:\s+(.+)') { $Matches[1].Trim() } else { "?" }
                        $srcIP = if ($msg -match 'Source Network Address:\s+(\S+)') { $Matches[1] } else { "-" }
                        $acct = if ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Failed Account: $acct | Reason: $reason | Source IP: $srcIP"
                    }

                    # Account locked out
                    4740 {
                        $acct = if ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        $caller = if ($msg -match 'Caller Computer Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Locked Account: $acct | From: $caller"
                    }

                    # Explicit logon / RDP
                    { $_ -in @(4648, 21, 23, 24, 25) } {
                        $acct = if ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        $srcIP = if ($msg -match 'Source Network Address:\s+(\S+)') { $Matches[1] } else { "-" }
                        $session = if ($msg -match 'Session ID:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Account: $acct | Source IP: $srcIP | Session: $session"
                    }

                    # Process created
                    4688 {
                        $proc = if ($msg -match 'New Process Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $cmdline = if ($msg -match 'Process Command Line:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $parentFull = if ($msg -match 'Creator Process Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        if ($cmdline.Length -gt 200) {
                            $cut = $cmdline.Substring(0, 200)
                            $lastSpace = $cut.LastIndexOf(' ')
                            $cmdline = $(if ($lastSpace -gt 100) { $cut.Substring(0, $lastSpace) } else { $cut }) + "..."
                        }
                        $parentName = if ($parentFull -ne "-") { [System.IO.Path]::GetFileName($parentFull) } else { "-" }
                        "Process: $proc | CommandLine: $cmdline | Parent: $parentName"
                    }

                    # New service installed
                    7045 {
                        $svcName = if ($msg -match 'Service Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $svcFile = if ($msg -match 'Service File Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $svcType = if ($msg -match 'Service Type:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $svcAcct = if ($msg -match 'Service Account:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        "Service: $svcName | Path: $svcFile | Type: $svcType | Account: $svcAcct"
                    }

                    # Service state change
                    7036 {
                        $svcName = if ($msg -match "'(.+)'") { $Matches[1] } else { "-" }
                        $state = if ($msg -match 'entered the (\S+) state') { $Matches[1] } else { "-" }
                        "Service: $svcName | New State: $state"
                    }

                    # Scheduled task created/updated
                    { $_ -in @(4698, 4702, 106, 141, 200, 201) } {
                        $taskName = if ($msg -match 'Task Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $acct = if ($msg -match 'Subject:\s*\r?\n\s+Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Task: $taskName | Account: $acct"
                    }

                    # Account created/deleted/modified
                    { $_ -in @(4720, 4722, 4724, 4726, 4732, 4756) } {
                        $targetAcct = if ($msg -match 'Target Account.*?Account Name:\s+(\S+)') { $Matches[1] } elseif ($msg -match 'Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        $callerAcct = if ($msg -match 'Subject.*?Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Target Account: $targetAcct | Performed By: $callerAcct"
                    }

                    # PowerShell script block
                    4104 {
                        $scriptText = if ($msg -match 'ScriptBlock Text:\s*\r?\n(.+?)(?:\r?\n|$)') { $Matches[1].Trim() } else {
                            ($msg -split "`n" | Where-Object { $_ -match $regexPattern } | Select-Object -First 1).Trim()
                        }
                        if ($scriptText.Length -gt 200) { $scriptText = $scriptText.Substring(0, 200) + "..." }
                        "Script: $scriptText"
                    }

                    # Sysmon process create
                    1 {
                        $image = if ($msg -match 'Image:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $cmdline = if ($msg -match 'CommandLine:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $parentFull = if ($msg -match 'ParentImage:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        # Trim CommandLine at 200 chars on a word boundary
                        if ($cmdline.Length -gt 200) {
                            $cut = $cmdline.Substring(0, 200)
                            $lastSpace = $cut.LastIndexOf(' ')
                            $cmdline = $(if ($lastSpace -gt 100) { $cut.Substring(0, $lastSpace) } else { $cut }) + "..."
                        }
                        # Show only filename for parent to keep it readable
                        $parentName = if ($parentFull -ne "-") { [System.IO.Path]::GetFileName($parentFull) } else { "-" }
                        "Image: $image | CommandLine: $cmdline | Parent: $parentName"
                    }

                    # Sysmon network connect
                    3 {
                        $image = if ($msg -match 'Image:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $destIP = if ($msg -match 'DestinationIp:\s+(\S+)') { $Matches[1] } else { "-" }
                        $destPort = if ($msg -match 'DestinationPort:\s+(\S+)') { $Matches[1] } else { "-" }
                        $destHost = if ($msg -match 'DestinationHostname:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Process: $image | Dest: $destHost ($destIP`:$destPort)"
                    }

                    # Sysmon file created
                    11 {
                        $image = if ($msg -match 'Image:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $target = if ($msg -match 'TargetFilename:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        "Process: $image | File Created: $target"
                    }

                    # Sysmon registry
                    { $_ -in @(12, 13) } {
                        $image = if ($msg -match 'Image:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $target = if ($msg -match 'TargetObject:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $details = if ($msg -match 'Details:\s+(.+)') { $Matches[1].Trim() } else { "" }
                        "Process: $image | Key: $target$(if ($details) { " | Value: $details" })"
                    }

                    # Event log cleared
                    104 {
                        $channel = if ($msg -match 'Log Name:\s+(.+)') { $Matches[1].Trim() } else { "-" }
                        $acct = if ($msg -match 'Subject:\s*\r?\n\s+Account Name:\s+(\S+)') { $Matches[1] } else { "-" }
                        "Log Cleared: $channel | By: $acct"
                    }

                    # WinRM remote session events
                    { $_ -in @(91, 142, 168, 169) } {
                        $msg2    = try { $evt.Message } catch { "" }
                        $srcIP   = if ($msg2 -match '(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})') { $Matches[1] } else { "-" }
                        $account = if ($msg2 -match 'User:\s+(\S+)') { $Matches[1] } elseif ($msg2 -match 'account[^:]*:\s+(\S+)') { $Matches[1] } else { "-" }
                        $scheme  = if ($msg2 -match 'Authentication Scheme:\s*(\S+)') { $Matches[1] } elseif ($msg2 -match 'auth.*?scheme[^:]*:\s*(\S+)') { $Matches[1] } else { "-" }
                        "Source IP: $srcIP | Account: $account | Auth: $scheme"
                    }

                    # Default - pull the matching keyword line
                    default {
                        $matchLine = ($msg -split "`n" | Where-Object { $_ -match $regexPattern } | Select-Object -First 1)
                        if ($matchLine) { $matchLine.Trim() } else { $msg.Substring(0, [Math]::Min(250, $msg.Length)).Trim() }
                    }
                }

                $results.Add([PSCustomObject]@{
                    Type            = "Event: $shortLog"
                    User            = $evtUser
                    Timestamp       = $evt.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                    Name            = "$friendlyDesc (ID $($evt.Id))"
                    Value           = $detail
                    SHA1            = "N/A"
                    SHA256          = "N/A"
                    RemediationType = "None"
                    RemediationPath = "N/A"
                })
            }
        } catch { }
    }

    # Collapse repeated MSI Reconfigured (1035) events for the same product into one summary entry
    if ($results.Count -gt 0) {
        $msiReconfig = $results | Where-Object { $_.Name -like "*MSI Product Reconfigured*" }
        $otherResults = $results | Where-Object { $_.Name -notlike "*MSI Product Reconfigured*" }
        if ($msiReconfig.Count -gt 1) {
            $groups = $msiReconfig | Group-Object { $_.Value -replace '\d{2}:\d{2}:\d{2}', '' }
            $collapsed = [System.Collections.Generic.List[PSCustomObject]]::new()
            foreach ($g in $groups) {
                if ($g.Count -eq 1) { $collapsed.Add($g.Group[0]); continue }
                $sorted = $g.Group | Sort-Object Timestamp
                $first = $sorted[0]; $last = $sorted[-1]
                $collapsed.Add([PSCustomObject]@{
                    Type            = $first.Type
                    User            = $first.User
                    Timestamp       = "$($last.Timestamp)  (repeated $($g.Count)x, earliest: $($first.Timestamp))"
                    Name            = $first.Name
                    Value           = $first.Value
                    SHA1            = "N/A"; SHA256 = "N/A"
                    RemediationType = "None"; RemediationPath = "N/A"
                })
            }
            $results = [System.Collections.Generic.List[PSCustomObject]]::new()
            foreach ($r in $otherResults) { $results.Add($r) }
            foreach ($r in $collapsed) { $results.Add($r) }
        }
    }

    if ($results.Count -gt 0) {
        Process-RemediationLoop -items $results -title "EVENT LOG SEARCH: $($keywords -join ', ')"
    } else {
        Write-Host "`n[-] No matching events found in the selected timeframe." -ForegroundColor Red
        Pause
    }
}

function Get-RecentlyWrittenFiles {
    Show-Banner
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "  RECENTLY WRITTEN FILES HUNT (CLICKFIX / DRIVE-BY TRIAGE)" -ForegroundColor Yellow
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host " [+] Enter Timeframe to check for recently written files:" -ForegroundColor Cyan
    Write-Host "     Examples: '30m' (30 mins), '1h' (1 hour), '2h' (2 hours), '1d' (1 day)" -ForegroundColor DarkGray
    $timeInput = Repair-Input (Read-Host "Q to cancel or  [?]")
    if ($timeInput -eq 'Q' -or $timeInput -eq 'q') { return }
    
    if (-not $timeInput) {
        Write-Host "[-] No input provided. Defaulting to past 1 hour." -ForegroundColor Red
        $timeInput = "1h"
    }

    $parsedTime = Parse-Timeframe -inputString $timeInput
    if (-not $parsedTime) {
        Write-Host "[-] ERROR: Could not parse timeframe format. Defaulting to past 1 hour." -ForegroundColor Red
        $parsedTime = Parse-Timeframe -inputString "1h"
    }

    $startTime = $parsedTime.StartTime
    Write-Host "`n[*] Scanning high-value drop directories for files written since: $($startTime.ToString('yyyy-MM-dd HH:mm:ss'))..." -ForegroundColor Yellow

    # Executable/script types - primary threat indicators
    $targetExtensions = @(
        "*.exe", "*.dll", "*.bat", "*.ps1", "*.vbs", "*.js", "*.msi", "*.hta", "*.scr", "*.cmd", "*.wsf",
        "*.zip", "*.rar", "*.7z", "*.iso",
        # Common lure file types attackers use to disguise payloads
        "*.pdf", "*.docx", "*.xlsx", "*.png", "*.jpg", "*.jpeg",
        # Custom container/staging extensions seen in advanced campaigns
        "*.man"
    )
    # Extensions to flag as noise even if found (shortcuts - log separately)
    $noisyExtensions = @(".lnk", ".url")
    
    $searchPaths = @()
    $userDirs = Get-ChildItem -Path "C:\Users" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @("All Users", "Default", "Default User", "Public") }
    
    # Subdirectories of AppData\Local too noisy to scan fully (browser caches, package caches etc.)
    $appDataLocalExcludes = @(
        "Google","Microsoft","BraveSoftware","Mozilla","Package Cache",
        "Packages","Programs","pip","conda","npm","nuget","yarn","Pub",
        "D3DSCache","FontCache","CrashDumps","VirtualStore","History",
        "Comms","ConnectedDevicesPlatform","PlaceholderTileLogoFolder"
    )

    foreach ($ud in $userDirs) {
        $searchPaths += Join-Path $ud.FullName "Downloads"
        $searchPaths += Join-Path $ud.FullName "Desktop"
        $searchPaths += Join-Path $ud.FullName "Documents"
        $searchPaths += Join-Path $ud.FullName "AppData\Local\Temp"
        $searchPaths += Join-Path $ud.FullName "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"

        # Scan AppData\Local subfolders individually, skipping known-noisy ones
        $appLocalBase = Join-Path $ud.FullName "AppData\Local"
        if (Test-Path $appLocalBase) {
            Get-ChildItem $appLocalBase -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -notin $appDataLocalExcludes } |
                ForEach-Object { $searchPaths += $_.FullName }
        }

        # AppData\Roaming - scan root-level subfolders, exclude Microsoft (contains Recent, lnk noise)
        $searchPaths += Join-Path $ud.FullName "AppData\Roaming\Microsoft\Windows\Start Menu\Programs"
        $roamingBase = Join-Path $ud.FullName "AppData\Roaming"
        if (Test-Path $roamingBase) {
            Get-ChildItem $roamingBase -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -ne "Microsoft" } |
                ForEach-Object { $searchPaths += $_.FullName }
        }
        # Specific Microsoft subpaths known to be used as drop locations
        $searchPaths += Join-Path $ud.FullName "AppData\Local\Microsoft\Windows\Caches"
    }
    $searchPaths += "C:\Users\Public"
    $searchPaths += @("C:\ProgramData", "C:\Windows\Temp", "C:\Temp")

    $results = @()
    $dirCount = 0
    $matchCount = 0

    # --- DOCUMENTS - NEW FOLDER CHECK ---
    # A newly created folder in Documents is worth flagging on its own, even if it's empty or
    # contains only files outside the target extension list (the main recursive scan below only
    # reports matching files inside subfolders, not the folder's own creation).
    foreach ($ud in $userDirs) {
        $docsPath = Join-Path $ud.FullName "Documents"
        if (-not (Test-Path $docsPath)) { continue }
        Get-ChildItem $docsPath -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.CreationTime -ge $startTime -or $_.LastWriteTime -ge $startTime) {
                $owner = Get-AssociatedUser -path $_.FullName
                $matchCount++
                $results += [PSCustomObject]@{
                    Type            = "Recently Written File"
                    User            = $owner
                    Timestamp       = "Created: $($_.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) | Modified: $($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                    Name            = $_.Name
                    Value           = "$($_.FullName)  [NEW FOLDER in Documents]"
                    SHA1            = "N/A"
                    SHA256          = "N/A"
                    RemediationType = "File"
                    RemediationPath = $_.FullName
                }
            }
        }
    }

    # --- USER PROFILE ROOT - NEW FOLDERS / DROPPED FILES CHECK ---
    # The profile root itself (C:\Users\<user>\) isn't in the recursive scan, so a folder or file
    # placed directly there (e.g. a hidden staging folder) would otherwise be missed entirely.
    # Folders are judged by CreationTime only: standard profile folders (AppData, Downloads...)
    # have their LastWriteTime updated constantly by normal activity, which would be pure noise.
    foreach ($ud in $userDirs) {
        Get-ChildItem $ud.FullName -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Attributes -match "ReparsePoint") { return }   # legacy junctions like "Application Data"
            if ($_.CreationTime -ge $startTime) {
                $hiddenTag = if ($_.Attributes -match "Hidden") { " [HIDDEN]" } else { "" }
                $owner = Get-AssociatedUser -path $_.FullName
                $matchCount++
                $results += [PSCustomObject]@{
                    Type            = "Recently Written File"
                    User            = $owner
                    Timestamp       = "Created: $($_.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) | Modified: $($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                    Name            = $_.Name
                    Value           = "$($_.FullName)  [NEW FOLDER in user profile root]$hiddenTag"
                    SHA1            = "N/A"
                    SHA256          = "N/A"
                    RemediationType = "File"
                    RemediationPath = $_.FullName
                }
            }
        }

        foreach ($ext in $targetExtensions) {
            Get-ChildItem $ud.FullName -Filter $ext -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                if ($noisyExtensions -contains $_.Extension.ToLower()) { return }
                if ($_.CreationTime -ge $startTime -or $_.LastWriteTime -ge $startTime) {
                    $hiddenTag = if ($_.Attributes -match "Hidden") { " [HIDDEN]" } else { "" }
                    $owner = Get-AssociatedUser -path $_.FullName
                    $hashes = Get-FileHashes -filePath $_.FullName
                    $matchCount++
                    $results += [PSCustomObject]@{
                        Type            = "Recently Written File"
                        User            = $owner
                        Timestamp       = "Created: $($_.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) | Modified: $($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                        Name            = $_.Name
                        Value           = "$($_.FullName)  [Dropped in user profile root]$hiddenTag"
                        SHA1            = $hashes.SHA1
                        SHA256          = $hashes.SHA256
                        RemediationType = "File"
                        RemediationPath = $_.FullName
                    }
                }
            }
        }
    }

    foreach ($path in $searchPaths) {
        if (-not (Test-Path $path)) { continue }
        
        $queue = [System.Collections.Generic.Queue[string]]::new()
        $queue.Enqueue($path)

        while ($queue.Count -gt 0) {
            $currentPath = $queue.Dequeue()
            $dirCount++
            if ($dirCount % 50 -eq 0) {
                Write-Host "[*] Scanning: $dirCount directories checked, $matchCount matches so far..." -ForegroundColor DarkGray
                [Console]::Out.Flush()
            }
            
            foreach ($ext in $targetExtensions) {
                $files = Get-ChildItem -Path $currentPath -Filter $ext -File -Force -ErrorAction SilentlyContinue
                foreach ($file in $files) {
                    if ($file.LastWriteTime -ge $startTime -or $file.CreationTime -ge $startTime) {
                        # Skip shortcut/url files - they are Windows artifacts, not threats
                        if ($noisyExtensions -contains $file.Extension.ToLower()) { continue }
                        $owner = Get-AssociatedUser -path $file.FullName
                        $hashes = Get-FileHashes -filePath $file.FullName
                        $matchCount++
                        $results += [PSCustomObject]@{
                            Type            = "Recently Written File"
                            User            = $owner
                            Timestamp       = "Created: $($file.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) | Modified: $($file.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                            Name            = $file.Name
                            Value           = $file.FullName
                            SHA1            = $hashes.SHA1
                            SHA256          = $hashes.SHA256
                            RemediationType = "File"
                            RemediationPath = $file.FullName
                        }
                    }
                }
            }

            $subDirs = Get-ChildItem -Path $currentPath -Directory -Force -ErrorAction SilentlyContinue
            foreach ($sd in $subDirs) {
                if ($sd.Attributes -match "ReparsePoint") { continue }
                $queue.Enqueue($sd.FullName)
            }
        }
    }

    # --- PROGRAM FILES - NEW FOLDERS/FILES CHECK ---
    # Program Files is excluded from the recursive scan above (too noisy - every app update
    # touches files there). Instead, do a shallow, targeted check: any NEW top-level folder or
    # top-level file created within the timeframe is worth flagging, since that indicates a
    # new application/payload was dropped rather than an existing one being updated.
    Write-Host "[*] Checking Program Files for newly created folders/files..." -ForegroundColor DarkGray
    foreach ($pfRoot in @("C:\Program Files", "C:\Program Files (x86)")) {
        if (-not (Test-Path $pfRoot)) { continue }

        # New top-level folders (new application installs)
        Get-ChildItem $pfRoot -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.CreationTime -ge $startTime) {
                $owner = Get-AssociatedUser -path $_.FullName
                $matchCount++
                $results += [PSCustomObject]@{
                    Type            = "Recently Written File"
                    User            = $owner
                    Timestamp       = "Created: $($_.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) | Modified: $($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                    Name            = $_.Name
                    Value           = "$($_.FullName)  [NEW FOLDER in Program Files]"
                    SHA1            = "N/A"
                    SHA256          = "N/A"
                    RemediationType = "File"
                    RemediationPath = $_.FullName
                }
            }
        }

        # New top-level files matching target extensions (dropped directly in Program Files root)
        foreach ($ext in $targetExtensions) {
            Get-ChildItem $pfRoot -Filter $ext -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
                if ($_.CreationTime -ge $startTime -or $_.LastWriteTime -ge $startTime) {
                    if ($noisyExtensions -contains $_.Extension.ToLower()) { return }
                    $owner = Get-AssociatedUser -path $_.FullName
                    $hashes = Get-FileHashes -filePath $_.FullName
                    $matchCount++
                    $results += [PSCustomObject]@{
                        Type            = "Recently Written File"
                        User            = $owner
                        Timestamp       = "Created: $($_.CreationTime.ToString('yyyy-MM-dd HH:mm:ss')) | Modified: $($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                        Name            = $_.Name
                        Value           = "$($_.FullName)  [Dropped in Program Files root]"
                        SHA1            = $hashes.SHA1
                        SHA256          = $hashes.SHA256
                        RemediationType = "File"
                        RemediationPath = $_.FullName
                    }
                }
            }
        }
    }

    if ($results.Count -gt 0) {
        Process-RemediationLoop -items $results -title "RECENTLY WRITTEN FILES (SINCE $($startTime.ToString('HH:mm:ss')))"
    } else {
        Write-Host "`n[+] No recently written files matching target extensions were found." -ForegroundColor Green
        Pause
    }
}

function Get-RunMRU {
    Show-Banner
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "  RUNMRU EXECUTION HUNT (CLICKFIX TRIAGE)" -ForegroundColor Yellow
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    $confirm = Read-Host " [?] Press ENTER to begin scan or Q to cancel"
    if ($confirm -eq 'Q' -or $confirm -eq 'q') { return }
    Write-Host "[*] Scanning RunMRU registry keys across all users..." -ForegroundColor Yellow
    
    $results = @()
    $loadedOfflineHives = @()
    
    try {
        # 1. Loaded HKU RunMRU (Active Users) - includes Azure AD (S-1-12-1-*) and standard (S-1-5-*)
        $loadedSids = Get-ChildItem HKU: | Where-Object { $_.PSChildName -notmatch '_Classes$' -and $_.PSChildName -match '^S-1-' }
        $scannedSids = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($sidObj in $loadedSids) {
            $sid = $sidObj.PSChildName
            $scannedSids.Add($sid) | Out-Null
            $username = Resolve-SidToUsername -sid $sid
            $path = "HKU:\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
            if (Test-Path $path) {
                $properties = Get-ItemProperty -Path $path
                # Read MRUList to get chronological order (most recent first)
                $mruOrder = $properties.MRUList
                $orderedKeys = if ($mruOrder) { $mruOrder.ToCharArray() } else {
                    $properties.psobject.properties | Where-Object { $_.Name -match '^[a-z]$' } | ForEach-Object { $_.Name[0] }
                }
                foreach ($key in $orderedKeys) {
                    $prop = $properties.psobject.properties | Where-Object { $_.Name -eq [string]$key } | Select-Object -First 1
                    if (-not $prop) { continue }
                    $cleanValue = $prop.Value -replace '\\\d+$', '' -replace '\x00', ''
                    $results += [PSCustomObject]@{
                        Type            = "RunMRU Command"
                        User            = $username
                        Timestamp       = "Order: Most recent first"
                        Name            = ($cleanValue -split ' ')[0]
                        Value           = $cleanValue
                        SHA1            = "N/A"
                        SHA256          = "N/A"
                        RemediationType = "Registry"
                        RemediationPath = $path
                    }
                }
            }
        }
        
        # 2. Offline HKU RunMRU (Logged-off Users) - mount NTUSER.DAT for profiles not already scanned above
        $userProfiles = Get-ChildItem "C:\Users" -Directory
        foreach ($profile in $userProfiles) {
            if ($profile.Name -in @("All Users", "Default", "Default User", "Public")) { continue }
            
            # Check if this profile's SID was already loaded and scanned in step 1
            # Look up SID via ProfileList registry
            $profileSid = $null
            $profileListBase = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
            Get-ChildItem $profileListBase -ErrorAction SilentlyContinue | ForEach-Object {
                $pp = (Get-ItemProperty $_.PSPath -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
                if ($pp -and $pp -like "*\$($profile.Name)") { $profileSid = $_.PSChildName }
            }
            if ($profileSid -and $scannedSids.Contains($profileSid)) { continue }

            $tempHiveName = "S1_Triage_MRU_$($profile.Name)"
            if (Test-Path "HKU:\$tempHiveName") { continue }
            
            $ntuserPath = Join-Path $profile.FullName "NTUSER.DAT"
            if (Test-Path $ntuserPath) {
                reg.exe load "HKU\$tempHiveName" "$ntuserPath" 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    $loadedOfflineHives += $tempHiveName
                    $path = "HKU:\$tempHiveName\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
                    if (Test-Path $path) {
                        $properties = Get-ItemProperty -Path $path
                        $mruOrder = $properties.MRUList
                        $orderedKeys = if ($mruOrder) { $mruOrder.ToCharArray() } else {
                            $properties.psobject.properties | Where-Object { $_.Name -match '^[a-z]$' } | ForEach-Object { $_.Name[0] }
                        }
                        foreach ($key in $orderedKeys) {
                            $prop = $properties.psobject.properties | Where-Object { $_.Name -eq [string]$key } | Select-Object -First 1
                            if (-not $prop) { continue }
                            $cleanValue = $prop.Value -replace '\\\d+$', '' -replace '\x00', ''
                            $results += [PSCustomObject]@{
                                Type            = "RunMRU Command"
                                User            = "$($profile.Name) (Offline)"
                                Timestamp       = "Order: Most recent first"
                                Name            = ($cleanValue -split ' ')[0]
                                Value           = $cleanValue
                                SHA1            = "N/A"
                                SHA256          = "N/A"
                                RemediationType = "Registry"
                                RemediationPath = $path
                            }
                        }
                    }
                }
            }
        }
    } finally {
        # Always unload offline hives safely
        foreach ($hive in $loadedOfflineHives) {
            [GC]::Collect()
            [GC]::WaitForPendingFinalizers()
            reg.exe unload "HKU\$hive" 2>&1 | Out-Null
        }
    }
    
    if ($results.Count -gt 0) {
        Process-RemediationLoop -items $results -title "RUNMRU EXECUTION HISTORY (CLICKFIX TRIAGE)"
    } else {
        Write-Host "`n[+] No RunMRU execution history found." -ForegroundColor Green
        Pause
    }
}

function Get-InstallDateFromPath {
    param([string]$p)
    if (-not $p) { return "Unknown" }
    try {
        $item = Get-Item -Path $p -ErrorAction Stop
        return $item.CreationTime.ToString("yyyy-MM-dd HH:mm:ss")
    } catch { return "Unknown" }
}

function Get-PrefetchText {
    # Returns the readable text of a Prefetch (.pf) file so embedded paths can be searched.
    # Windows 10/11 store Prefetch files compressed (header "MAM"), so reading the raw bytes finds
    # nothing. Those are decompressed with the built-in Windows routine (ntdll RtlDecompressBufferEx,
    # XPRESS Huffman). Older uncompressed files are read as-is. Returns "" if it can't be read.
    param([string]$Path)
    try {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -ge 8 -and $bytes[0] -eq 0x4D -and $bytes[1] -eq 0x41 -and $bytes[2] -eq 0x4D) {
            if (-not ('RiposteNative.PrefetchDecompress' -as [type])) {
                Add-Type -ErrorAction Stop -TypeDefinition @'
using System; using System.Runtime.InteropServices;
namespace RiposteNative {
  public static class PrefetchDecompress {
    [DllImport("ntdll.dll")] static extern uint RtlGetCompressionWorkSpaceSize(ushort fmt, out uint bufWs, out uint fragWs);
    [DllImport("ntdll.dll")] static extern uint RtlDecompressBufferEx(ushort fmt, byte[] outBuf, int outSize, byte[] inBuf, int inSize, out int finalSize, byte[] ws);
    public static byte[] Decompress(byte[] data) {
      int size = BitConverter.ToInt32(data, 4);
      if (size <= 0 || size > 64 * 1024 * 1024) return null;
      byte[] comp = new byte[data.Length - 8];
      Array.Copy(data, 8, comp, 0, comp.Length);
      uint bufWs, fragWs;
      if (RtlGetCompressionWorkSpaceSize(4, out bufWs, out fragWs) != 0) return null;
      byte[] ws = new byte[fragWs];
      byte[] outBuf = new byte[size];
      int finalSize;
      if (RtlDecompressBufferEx(4, outBuf, size, comp, comp.Length, out finalSize, ws) != 0) return null;
      return outBuf;
    }
  }
}
'@
            }
            $bytes = [RiposteNative.PrefetchDecompress]::Decompress($bytes)
            if (-not $bytes) { return "" }
        }
        return [System.Text.Encoding]::Unicode.GetString($bytes)
    } catch { return "" }
}

function Get-RMMHunt {
    Show-Banner
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "  RMM SOFTWARE HUNT" -ForegroundColor Yellow
    Write-Host "  Scanning for Remote Monitoring & Management tools" -ForegroundColor DarkGray
    Write-Host "  Source: LOLRMM / CISA AA23-025A" -ForegroundColor DarkGray
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    $confirm = Read-Host " [?] Press ENTER to begin scan or Q to cancel"
    if ($confirm -eq 'Q' -or $confirm -eq 'q') { return }
    Write-Host "[*] Scanning processes, services, registry, and disk..." -ForegroundColor Yellow

    $results = @()

    $rmmTools = @(
        @{ Name = "AnyDesk";              Exes = @("anydesk.exe");                                                            Services = @("AnyDesk");                                    RegKeys = @("AnyDesk");                    Paths = @("$env:ProgramFiles\AnyDesk","$env:APPDATA\AnyDesk","C:\ProgramData\AnyDesk") },
        @{ Name = "eBLVD";               Exes = @("eblvd.exe","eblvdhost.exe","eblvd-host.exe","eblvdservice.exe");            Services = @("eBLVD","eBLVD Host","eBLVDService");           RegKeys = @("eBLVD");                      Paths = @("$env:ProgramFiles\eBLVD","${env:ProgramFiles(x86)}\eBLVD","$env:APPDATA\eBLVD") },
        @{ Name = "ScreenConnect";        Exes = @("screenconnect.clientservice.exe","connectwisecontrol.clientservice.exe","screenconnect.exe"); Services = @("ScreenConnect Client","ConnectWiseControl"); RegKeys = @("ScreenConnect","ConnectWise Control"); Paths = @("$env:ProgramFiles\ScreenConnect Client","$env:APPDATA\ScreenConnect Client") },
        @{ Name = "TeamViewer";           Exes = @("teamviewer.exe","teamviewer_service.exe","tv_w32.exe","tv_x64.exe");      Services = @("TeamViewer","TeamViewer12","TeamViewer13","TeamViewer14","TeamViewer15"); RegKeys = @("TeamViewer"); Paths = @("$env:ProgramFiles\TeamViewer","${env:ProgramFiles(x86)}\TeamViewer") },
        @{ Name = "GoTo (LogMeIn)";       Exes = @("logmein.exe","logmeinrescue.exe","goto.exe","g2mainapplication.exe","g2mstart.exe","lmiignition.exe","lmi_rescue.exe","lmi_rescue_srv.exe","support-logmeinrescue.exe","g2aservice.exe","gotoassistservice.exe"); Services = @("LogMeIn","LMIGuardianSvc","GoToMeeting","LMIRescue"); RegKeys = @("LogMeIn","GoTo","LogMeIn Rescue"); Paths = @("$env:ProgramFiles\LogMeIn","${env:ProgramFiles(x86)}\LogMeIn","$env:LOCALAPPDATA\LogMeIn Rescue Applet","$env:LOCALAPPDATA\LogMeIn") },
        @{ Name = "Atera";                Exes = @("ateraagent.exe","atera_agent.exe");                                        Services = @("AteraAgent");                                 RegKeys = @("Atera Networks");             Paths = @("$env:ProgramFiles\ATERA Networks") },
        @{ Name = "NinjaRMM";             Exes = @("ninjarmmagent.exe","ninjaone.exe","ninjapatcher.exe");                  Services = @("Ninja RMM Agent","NinjaRMMAgent","NinjaOne");  RegKeys = @("NinjaRMM","NinjaOne");        Paths = @("$env:ProgramFiles\NinjaRMMAgent","$env:ProgramFiles\NinjaOne") },
        @{ Name = "Splashtop";            Exes = @("srserver.exe","splashtopsos.exe","srmanager.exe","sragent.exe","srservice.exe","splashtop-streamer.exe","splashtopstreamer.exe","strwinclt.exe");           Services = @("SplashtopRemoteService","SRService");         RegKeys = @("Splashtop");                  Paths = @("$env:ProgramFiles\Splashtop","${env:ProgramFiles(x86)}\Splashtop") },
        @{ Name = "RemotePC";             Exes = @("remotepc.exe","remotepchd.exe","remotepcservice.exe");                     Services = @("RemotePCService","RemotePCUIService");        RegKeys = @("RemotePC");                   Paths = @("$env:ProgramFiles\RemotePC") },
        @{ Name = "Kaseya VSA";           Exes = @("agentmon.exe","kaseyaremotecontrol.exe");                                  Services = @("Kaseya Agent","KaseyaRemoteControl");         RegKeys = @("Kaseya");                     Paths = @("$env:ProgramFiles\Kaseya") },
        @{ Name = "ConnectWise Automate"; Exes = @("ltsvc.exe","ltsvcmon.exe","lttray.exe");                                   Services = @("LTService","LTSvcMon");                       RegKeys = @("LabTech Software");           Paths = @("C:\Windows\LTSvc","$env:ProgramFiles\LabTech") },
        @{ Name = "Datto RMM";            Exes = @("caagent.exe","cagservice.exe");                                            Services = @("CAGService","CentraStageService");            RegKeys = @("CentraStage","Datto RMM");    Paths = @("$env:ProgramFiles\CentraStage") },
        @{ Name = "MeshCentral (MeshAgent)"; Exes = @("meshagent.exe");                                                       Services = @("Mesh Agent");                                 RegKeys = @("Mesh Agent");                 Paths = @("$env:ProgramFiles\Mesh Agent") },
        @{ Name = "NetSupport Manager";   Exes = @("client32.exe","pcictlui.exe","nsm.exe");                                   Services = @("NetSupport Manager");                        RegKeys = @("NetSupport Manager");         Paths = @("$env:ProgramFiles\NetSupport","${env:ProgramFiles(x86)}\NetSupport") },
        @{ Name = "SimpleHelp";           Exes = @("simpleservice.exe","simplegatewayservice.exe");                            Services = @("SimpleService","SimpleGatewayService");      RegKeys = @("SimpleHelp");                 Paths = @("$env:ProgramFiles\SimpleHelp") },
        @{ Name = "Supremo";              Exes = @("supremo.exe","supremoservice.exe");                                        Services = @("SupremoService");                             RegKeys = @("Supremo");                    Paths = @("$env:ProgramFiles\Supremo","$env:APPDATA\Supremo") },
        @{ Name = "Remote Utilities";     Exes = @("rutserv.exe","rfusclient.exe");                                            Services = @("RUT Service");                               RegKeys = @("Remote Utilities");           Paths = @("$env:ProgramFiles\Remote Utilities - Host") },
        @{ Name = "Ammyy Admin";          Exes = @("aa_v3.exe","ammyy_admin.exe");                                             Services = @();                                            RegKeys = @("Ammyy");                      Paths = @() },
        @{ Name = "Action1";              Exes = @("action1_agent.exe","action1_remote.exe");                                  Services = @("Action1 Agent");                             RegKeys = @("Action1");                    Paths = @("$env:ProgramFiles\Action1") },
        @{ Name = "Pulseway";             Exes = @("pulseway.exe","pcmonitor.exe");                                            Services = @("Pulseway","PCMonitor");                      RegKeys = @("Pulseway","MMSOFT Design");   Paths = @("$env:ProgramFiles\Pulseway") },
        @{ Name = "N-able N-sight";       Exes = @("winagent.exe","wr_system_monitor.exe");                                    Services = @("Windows Agent","Advanced Monitoring Agent"); RegKeys = @("Advanced Monitoring Agent");  Paths = @("$env:ProgramFiles\Advanced Monitoring Agent") },
        @{ Name = "N-able Take Control";  Exes = @("basupsrvc.exe","basupapp.exe","bomgar-scc.exe","bomgar-pac.exe");            Services = @("BASupportExpressSrvcU","Bomgar Remote Support");      RegKeys = @("Bomgar","Take Control","N-able Take Control"); Paths = @("$env:ProgramFiles\Bomgar","${env:ProgramFiles(x86)}\Bomgar","$env:ProgramFiles\N-able Technologies\Take Control") },
        @{ Name = "ITAgent";              Exes = @("itagentrmmsender.exe","itagentrmmsendersl.exe");                             Services = @("ITAgent");                                    RegKeys = @("ITAgent");                    Paths = @("$env:ProgramFiles\ITAgent","${env:ProgramFiles(x86)}\ITAgent") },
        @{ Name = "Zoho Assist";          Exes = @("zohoassist.exe","zaservice.exe");                                          Services = @("ZohoAssistService","Zoho Assist Unattended Agent"); RegKeys = @("Zoho Assist");       Paths = @("$env:ProgramFiles\ZohoAssist") },
        @{ Name = "Cloudflare Tunnel";    Exes = @("cloudflared.exe");                                                         Services = @("Cloudflared");                               RegKeys = @("Cloudflare");                 Paths = @("$env:ProgramFiles\Cloudflare","$env:APPDATA\cloudflared") },
        @{ Name = "TacticalRMM";          Exes = @("tacticalrmm.exe");                                                         Services = @("tacticalrmm","Mesh Agent");                  RegKeys = @("TacticalRMM");               Paths = @("$env:ProgramFiles\TacticalRMM") },
        @{ Name = "PDQ Deploy";           Exes = @("pdqdeploy.exe","pdqdeployrunner.exe");                                     Services = @("PDQDeployRunner");                           RegKeys = @("PDQ Deploy");                 Paths = @("$env:ProgramFiles\PDQ Deploy") },
        @{ Name = "FleetDeck";            Exes = @("fleetdeck_agent.exe","fleetdeck_agent_svc.exe");                           Services = @("FleetDeck Agent");                           RegKeys = @("FleetDeck");                  Paths = @("$env:ProgramFiles\FleetDeck") },
        @{ Name = "RustDesk";             Exes = @("rustdesk.exe");                                                            Services = @("RustDesk");                                   RegKeys = @("RustDesk");                   Paths = @("$env:ProgramFiles\RustDesk") },
        @{ Name = "Syncro";               Exes = @("syncro.service.exe","syncro.service.runner.exe","syncro.app.runner.exe","syncro.overmind.service.exe","syncrolive.agent.runner.exe","syncrolive.service.runner.exe","kabuto.service.runner.exe"); Services = @("Syncro","Kabuto"); RegKeys = @("Syncro"); Paths = @("$env:ProgramFiles\RepairTech","C:\ProgramData\Syncro") },
        @{ Name = "ITarian (Comodo)";     Exes = @("rmmservice.exe","itsmagent.exe","itsmservice.exe");                         Services = @("ITarian","ITSMService");                      RegKeys = @("ITarian","COMODO ITSM");      Paths = @("${env:ProgramFiles(x86)}\ITarian","$env:ProgramFiles\ITarian","${env:ProgramFiles(x86)}\COMODO\Comodo ITSM") },
        @{ Name = "Level";                Exes = @("level.exe");                                                               Services = @();                                            RegKeys = @();                             Paths = @("$env:ProgramFiles\Level") },
        @{ Name = "PDQ Connect";          Exes = @("pdq-connect-agent.exe","pdq-connect-updater.exe");                          Services = @("PDQConnect");                                 RegKeys = @("PDQConnect");                 Paths = @("$env:ProgramFiles\PDQ\PDQConnectAgent","C:\ProgramData\PDQ\PDQConnectAgent") },
        @{ Name = "MSP360 RMM";           Exes = @("rmm.agent.exe","rmm.agent.launcher.exe");                                   Services = @("RMM.Agent");                                  RegKeys = @("MSP360");                     Paths = @("$env:ProgramFiles\RMM Agent") },
        @{ Name = "Chrome Remote Desktop"; Exes = @("remoting_host.exe");                                                        Services = @("chromoting");                                 RegKeys = @("Chrome Remote Desktop");      Paths = @("${env:ProgramFiles(x86)}\Google\Chrome Remote Desktop","$env:ProgramFiles\Google\Chrome Remote Desktop") },
        @{ Name = "Quick Assist";         Exes = @("quickassist.exe");                                                         Services = @();                                            RegKeys = @();                             Paths = @() },
        @{ Name = "GotoHTTP";             Exes = @("gotohttp.exe");                                                            Services = @();                                            RegKeys = @();                             Paths = @() },
        @{ Name = "DWService";            Exes = @("dwagsvc.exe","dwagent.exe");                                                Services = @("DWAgent");                                    RegKeys = @("DWAgent");                    Paths = @("$env:ProgramFiles\DWAgent") },
        @{ Name = "VNC (UltraVNC/TightVNC/RealVNC)"; Exes = @("winvnc.exe","ultravnc*.exe","tvnserver.exe","vncserver.exe"); Services = @("uvnc_service","tvnserver","vncserver"); RegKeys = @("UltraVNC","TightVNC","RealVNC"); Paths = @("$env:ProgramFiles\uvnc bvba","$env:ProgramFiles\TightVNC","$env:ProgramFiles\RealVNC") },
        @{ Name = "AnyViewer";            Exes = @("anyviewer.exe","rcservice.exe","rcclient.exe");                             Services = @("RCService");                                  RegKeys = @("AnyViewer");                  Paths = @("${env:ProgramFiles(x86)}\AnyViewer","$env:ProgramFiles\AnyViewer") },
        @{ Name = "ToDesk";               Exes = @("todesk.exe","todesk_service.exe");                                          Services = @("ToDesk");                                     RegKeys = @("ToDesk");                     Paths = @("$env:ProgramFiles\ToDesk","${env:ProgramFiles(x86)}\ToDesk") },
        @{ Name = "UltraViewer";          Exes = @("ultraviewer*.exe");                                                        Services = @("UltraViewer");                                RegKeys = @("UltraViewer");                Paths = @("${env:ProgramFiles(x86)}\UltraViewer","$env:ProgramFiles\UltraViewer") },
        @{ Name = "LiteManager";          Exes = @("romserver.exe","romviewer.exe");                                            Services = @();                                            RegKeys = @("LiteManager");                Paths = @() },
        @{ Name = "Radmin";               Exes = @("radmin.exe","rserver3.exe");                                                Services = @("RServer3");                                   RegKeys = @("Radmin");                     Paths = @() },
        @{ Name = "ngrok";                Exes = @("ngrok.exe");                                                               Services = @();                                            RegKeys = @();                             Paths = @() },
        @{ Name = "AeroAdmin";            Exes = @("aeroadmin.exe");                                                           Services = @();                                            RegKeys = @();                             Paths = @() },
        @{ Name = "Getscreen";            Exes = @("getscreen.exe");                                                           Services = @();                                            RegKeys = @("Getscreen");                  Paths = @() },
        @{ Name = "ISL Light";            Exes = @("isllight.exe","isllightclient.exe");                                        Services = @();                                            RegKeys = @("ISL Light");                  Paths = @() },
        @{ Name = "Remotely";             Exes = @("remotely_agent.exe","remotely_desktop.exe");                                Services = @("Remotely");                                   RegKeys = @();                             Paths = @() },
        @{ Name = "Nezha";                Exes = @("nezha-agent.exe");                                                         Services = @("nezha");                                      RegKeys = @();                             Paths = @() },
        @{ Name = "ManageEngine Remote Access Plus"; Exes = @("manageengine_remote_access_plus.exe");                          Services = @();                                            RegKeys = @("Remote Access Plus");         Paths = @() }
    )

    # Cache once for performance
    $runningProcs       = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue
    $installedServices  = Get-Service -ErrorAction SilentlyContinue
    $uninstallBases     = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    )

    $toolIndex = 0
    foreach ($tool in $rmmTools) {
        $toolIndex++
        Write-Host "[*] Checking $($tool.Name) ($toolIndex/$($rmmTools.Count))..." -ForegroundColor DarkGray
        $detections = @()

        # 1. Running processes
        foreach ($exe in $tool.Exes) {
            $matches = $runningProcs | Where-Object { $_.Name -like $exe }
            foreach ($proc in $matches) {
                $installDate = Get-InstallDateFromPath -p $proc.ExecutablePath
                $detections += [PSCustomObject]@{
                    DetectionType = "Running Process"
                    Detail        = "PID $($proc.ProcessId) | $($proc.ExecutablePath)"
                    RemType       = "Process"
                    RemPath       = $proc.ProcessId
                    InstallDate   = $installDate
                }
            }
        }

        # 2. Installed services
        foreach ($svcName in $tool.Services) {
            $matches = $installedServices | Where-Object { $_.Name -like "*$svcName*" -or $_.DisplayName -like "*$svcName*" }
            foreach ($svc in $matches) {
                # Get binary path from SCM for file creation time
                $svcBinPath = try {
                    (Get-CimInstance Win32_Service -Filter "Name='$($svc.Name)'" -ErrorAction Stop).PathName
                } catch { $null }
                $svcExePath = if ($svcBinPath) { Extract-FilePath -cmdline $svcBinPath } else { $null }
                $installDate = Get-InstallDateFromPath -p $svcExePath
                $detections += [PSCustomObject]@{
                    DetectionType = "Service"
                    Detail        = "Service: $($svc.Name) | Status: $($svc.Status)"
                    RemType       = "Service"
                    RemPath       = $svc.Name
                    InstallDate   = $installDate
                }
            }
        }

        # 3. Uninstall registry keys
        foreach ($regBase in $uninstallBases) {
            if (-not (Test-Path $regBase)) { continue }
            $subKeys = Get-ChildItem $regBase -ErrorAction SilentlyContinue
            foreach ($key in $subKeys) {
                $displayName = (Get-ItemProperty -Path $key.PSPath -Name DisplayName -ErrorAction SilentlyContinue).DisplayName
                if (-not $displayName) { continue }
                foreach ($regKw in $tool.RegKeys) {
                    if ($displayName -like "*$regKw*") {
                        $installLoc = (Get-ItemProperty -Path $key.PSPath -Name InstallLocation -ErrorAction SilentlyContinue).InstallLocation
                        # Registry InstallDate is stored as YYYYMMDD string
                        $regDateRaw = (Get-ItemProperty -Path $key.PSPath -Name InstallDate -ErrorAction SilentlyContinue).InstallDate
                        $installDate = if ($regDateRaw -match '^\d{8}$') {
                            try { [datetime]::ParseExact($regDateRaw, "yyyyMMdd", $null).ToString("yyyy-MM-dd") } catch { $regDateRaw }
                        } elseif ($regDateRaw) {
                            $regDateRaw
                        } else {
                            # Fall back to registry key last-write time
                            try { $key.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") } catch { "Unknown" }
                        }
                        $locPart = if ($installLoc) { " | Location: $installLoc" } else { "" }
                        $detections += [PSCustomObject]@{
                            DetectionType = "Installed (Registry)"
                            Detail        = "$displayName$locPart"
                            RemType       = "Registry"
                            RemPath       = $key.PSPath
                            InstallDate   = $installDate
                        }
                        break
                    }
                }
            }
        }

        # 4. Known paths on disk
        foreach ($path in $tool.Paths) {
            if ($path -and (Test-Path $path)) {
                $installDate = Get-InstallDateFromPath -p $path
                $detections += [PSCustomObject]@{
                    DetectionType = "Path on Disk"
                    Detail        = $path
                    RemType       = "File"
                    RemPath       = $path
                    InstallDate   = $installDate
                }
            }
        }

        # 4b. ScreenConnect Client folders use a unique instance ID suffix (e.g. "ScreenConnect Client (abc123)")
        # which the fixed paths above cannot match - scan Program Files directly for this pattern
        if ($tool.Name -eq "ScreenConnect") {
            foreach ($pfRoot in @("C:\Program Files (x86)", "C:\Program Files")) {
                if (-not (Test-Path $pfRoot)) { continue }
                Get-ChildItem $pfRoot -Directory -Filter "ScreenConnect Client*" -ErrorAction SilentlyContinue | ForEach-Object {
                    $installDate = Get-InstallDateFromPath -p $_.FullName
                    $detections += [PSCustomObject]@{
                        DetectionType = "Path on Disk"
                        Detail        = $_.FullName
                        RemType       = "File"
                        RemPath       = $_.FullName
                        InstallDate   = $installDate
                    }
                }
            }
        }

        foreach ($det in $detections) {
            $dateStr = if ($det.InstallDate) { $det.InstallDate } else { "Unknown" }

            # For ScreenConnect detections, attempt to extract relay server from system.config
            $relayInfo = ""
            $relayHost = ""
            $relayPort = ""
            if ($tool.Name -eq "ScreenConnect") {
                $configDir = $null
                # Try all available path hints to locate THIS SPECIFIC detection's install folder.
                # Do NOT fall back to "any ScreenConnect folder found on disk" - when multiple
                # instances exist (e.g. a legitimate one + a rogue one), that fallback attaches
                # the wrong instance's relay to every detection that lacks a clear path hint.
                $pathHints = @($det.Detail, $det.RemPath)
                foreach ($hint in $pathHints) {
                    if (-not $hint) { continue }
                    $m = [regex]::Match($hint, '(C:\\Program Files[^|"\r\n]*ScreenConnect Client[^\\|"\r\n]*)')
                    if ($m.Success) {
                        $candidate = $m.Groups[1].Value.TrimEnd('\ ','/')
                        if ($candidate -match '\.exe$|\.dll$') { $candidate = Split-Path $candidate -Parent }
                        if (Test-Path "$candidate\system.config") { $configDir = $candidate; break }
                    }
                }
                if ($configDir -and (Test-Path "$configDir\system.config")) {
                    try {
                        [xml]$cfg = Get-Content "$configDir\system.config" -Raw -ErrorAction Stop
                        $rawValue = $cfg.configuration.'ScreenConnect.ApplicationSettings'.setting.value
                        if ($rawValue -match '\?h=([^&]+)') { $relayHost = $Matches[1] } else { $relayHost = "" }
                        if ($rawValue -match '[&?]p=([^&]+)')  { $relayPort = $Matches[1] } else { $relayPort = "" }
                        if ($relayHost) {
                            $relayInfo = if ($relayPort) { "$relayHost`:$relayPort" } else { $relayHost }
                        }
                    } catch {}
                }
            }

            # Relay trust: check if relay is on known-good list
            $relayTrust = ""
            if ($relayInfo) {
                $knownRelays = @($env:SC_KNOWN_RELAY) + @("screenconnect.com","connectwise.com")
                $isKnown = $false
                foreach ($kr in $knownRelays) {
                    if ($kr -and $relayInfo -like "*$kr*") { $isKnown = $true; break }
                }
                if ($relayInfo -match "^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}") {
                    $relayTrust = " [UNKNOWN - IP-based relay]"
                } elseif ($isKnown) {
                    $relayTrust = " [OURS]"
                } else {
                    $relayTrust = " [UNKNOWN]"
                }
            }

            $results += [PSCustomObject]@{
                Type            = "RMM: $($tool.Name)"
                User            = $det.DetectionType
                Timestamp       = "Installed: $dateStr"
                Name            = $tool.Name
                Value           = $det.Detail
                SHA1            = if ($relayInfo) { "$relayInfo$relayTrust" } else { "N/A" }
                SHA256          = "N/A"
                RemediationType = $det.RemType
                RemediationPath = $det.RemPath
            }
        }
    }

    # --- DISGUISED RMM DETECTION (Authenticode Signature Scan) ---
    Write-Host "[*] Checking for disguised RMM binaries via digital signatures..." -ForegroundColor DarkGray

    # Known RMM vendor signing certificate subjects
    $rmmSigners = @{
        'ConnectWise'       = @('connectwise, llc','connectwise llc','connectwise inc')
        'TeamViewer'        = @('teamviewer gmbh','teamviewer germany gmbh')
        'AnyDesk'           = @('anydesk software gmbh')
        'LogMeIn'           = @('logmein, inc.','logmein inc','goto technologies usa, inc')
        'Atera'             = @('atera networks ltd')
        'NinjaRMM'          = @('ninjarmm llc','ninjaone')
        'Splashtop'         = @('splashtop inc.')
        'Kaseya'            = @('kaseya us llc','kaseya limited')
        'Datto'             = @('datto inc.','datto, inc.')
        'N-able'            = @('n-able technologies ltd','solarwinds worldwide')
        'Zoho'              = @('zoho corporation pvt. ltd.','zoho corporation')
        'RemotePC'          = @('remotepcinc.','idrive inc.')
        'NetSupport'        = @('netsupport ltd')
        'SimpleHelp'        = @('simple help limited')
        'Action1'           = @('action1 corporation')
        'Pulseway'          = @('mmsoft design ltd')
        'MeshCentral'       = @('ylian saint-hilaire')
        'FleetDeck'         = @('fleetdeck.io, inc.')
        'ITAgent'           = @('it agent, inc.')
    }

    # Collect known legitimate exe names to exclude (these are already caught by normal detection)
    $knownRmmExes = @()
    foreach ($t in $rmmTools) { foreach ($e in $t.Exes) { $knownRmmExes += $e.ToLower() } }

    # Scan running processes first - fastest and most impactful
    $procPaths = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.ExecutablePath -and $_.ExecutablePath -notmatch '(?i)^C:\\Windows\\' } |
        Select-Object -ExpandProperty ExecutablePath | Sort-Object -Unique

    # Also scan high-risk paths for recently written exes
    $filePaths = @()
    foreach ($ud in (Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(Public|Default|Default User|All Users)$' })) {
        foreach ($subPath in @("Downloads","AppData\Local\Temp","AppData\Roaming","Desktop")) {
            $scanDir = Join-Path $ud.FullName $subPath
            if (Test-Path $scanDir) {
                Get-ChildItem $scanDir -Filter "*.exe" -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -ge (Get-Date).AddDays(-30) } |
                    ForEach-Object { $filePaths += $_.FullName }
            }
        }
    }

    $allPathsToCheck = @($procPaths) + @($filePaths) | Sort-Object -Unique

    foreach ($exePath in $allPathsToCheck) {
        if (-not (Test-Path $exePath -ErrorAction SilentlyContinue)) { continue }
        $exeName = [System.IO.Path]::GetFileName($exePath).ToLower()
        # Skip if this is a known legitimate RMM executable name - already caught
        if ($knownRmmExes -contains $exeName) { continue }

        try {
            $sig = Get-AuthenticodeSignature -FilePath $exePath -ErrorAction Stop
            if (-not $sig -or -not $sig.SignerCertificate) { continue }
            $signerSubject = $sig.SignerCertificate.Subject.ToLower()

            foreach ($vendor in $rmmSigners.Keys) {
                $matched = $false
                foreach ($sigStr in $rmmSigners[$vendor]) {
                    if ($signerSubject -match [regex]::Escape($sigStr)) { $matched = $true; break }
                }
                if ($matched) {
                    # Only flag if the binary is NOT in the expected install path for this vendor
                    # A signed Splashtop exe in C:\Program Files\Splashtop\ is legitimate
                    $expectedPaths = $rmmTools | Where-Object { $_.Name -like "*$vendor*" } |
                        ForEach-Object { $_.Paths } | ForEach-Object { $_ }
                    $inExpectedPath = $false
                    foreach ($ep in $expectedPaths) {
                        $expandedEp = [System.Environment]::ExpandEnvironmentVariables($ep)
                        if ($exePath -like "$expandedEp*") { $inExpectedPath = $true; break }
                    }
                    # Check Program Files broadly for vendor name and known aliases
                    $vendorAliases = @{
                        'ConnectWise' = @('connectwise','itsplatform','saazod','labtech','screenconnect')
                        'TeamViewer'  = @('teamviewer')
                        'Splashtop'   = @('splashtop')
                        'LogMeIn'     = @('logmein','goto','lmi')
                        'Kaseya'      = @('kaseya','vorex')
                        'Datto'       = @('datto','centrastage')
                        'N-able'      = @('n-able','ncentral','solarwinds','advanced monitoring','bomgar','take control')
                        'NinjaRMM'    = @('ninja','ninjarmm','ninjaone')
                        'Atera'       = @('atera')
                        'Zoho'        = @('zoho')
                        'ITAgent'     = @('itagent')
                    }
                    if (-not $inExpectedPath) {
                        $aliases = if ($vendorAliases.ContainsKey($vendor)) { $vendorAliases[$vendor] } else { @($vendor.ToLower()) }
                        foreach ($alias in $aliases) {
                            if ($exePath -match "(?i)$([regex]::Escape($alias))") { $inExpectedPath = $true; break }
                        }
                    }
                    if ($inExpectedPath) { break } # Legitimate install location - skip
                    $statusFlag = switch ($sig.Status) {
                        'Valid'             { '' }
                        'NotSigned'         { ' [UNSIGNED]' }
                        'UnknownError'      { ' [UNKNOWN STATUS]' }
                        'HashMismatch'      { ' [HASH MISMATCH - TAMPERED]' }
                        default             { " [$($sig.Status.ToString().ToUpper())]" }
                    }
                    # Check for revoked specifically
                    if ($sig.StatusMessage -match 'revoked') { $statusFlag = ' [REVOKED]' }

                    $hashes = Get-FileHashes -filePath $exePath
                    $results += [PSCustomObject]@{
                        Type            = "RMM: $vendor (Disguised)"
                        User            = "Disguised Binary"
                        Timestamp       = "Detected: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
                        Name            = "[!] $exeName  signed by $vendor$statusFlag"
                        Value           = "Path: $exePath | Signer: $($sig.SignerCertificate.Subject)"
                        SHA1            = $hashes.SHA1
                        SHA256          = $hashes.SHA256
                        RemediationType = "File"
                        RemediationPath = $exePath
                    }
                    break
                }
            }
        } catch {}
    }

    # --- SCREENCONNECT EXTENDED DETECTION ---
    Write-Host "[*] Checking ScreenConnect ClickOnce, URI handlers, temp artifacts, prefetch..." -ForegroundColor DarkGray

    # Helper: extract relay host from any config/resource file in a directory
    function Get-SCRelayFromDir {
        param([string]$dir)
        if (-not $dir -or -not (Test-Path $dir)) { return "" }
        $files = Get-ChildItem $dir -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match "user\.config|\.config|\.resources" } |
            Select-Object -First 20
        foreach ($f in $files) {
            try {
                $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
                $txt = [System.Text.Encoding]::ASCII.GetString($bytes) + [System.Text.Encoding]::Unicode.GetString($bytes)
                $txt = $txt -replace "&amp;","&"
                $h = ""; $p = ""
                if ($txt -match '[?&]h=([^&\s<>\x00]+)') { $h = $Matches[1] -replace '["\x27]','' }
                if ($txt -match "[?&]p=(\d{2,5})") { $p = $Matches[1] }
                if ($h) { return if ($p) { "$h`:$p" } else { $h } }
            } catch {}
        }
        return ""
    }

    # ClickOnce detection - scre*tion* folders under AppData\Local\Apps\2.0
    # NOTE: the ClickOnce cache folder is created the FIRST time a given client version is
    # downloaded. Later browser-launched sessions reuse the cached copy, so its creation date is
    # "first cached", not when the latest session ran. The last run time comes from Prefetch:
    # each ScreenConnect .pf file records the full path it ran from, so it can be matched to the
    # specific ClickOnce folder.
    $scPrefetch = @()
    try {
        Get-ChildItem "C:\Windows\Prefetch" -Filter "SCREENCONNECT*.pf" -ErrorAction SilentlyContinue | ForEach-Object {
            $pfText = (Get-PrefetchText -Path $_.FullName).ToUpper()
            $scPrefetch += [PSCustomObject]@{ LastRun = $_.LastWriteTime; Text = $pfText }
        }
    } catch {}

    try {
        Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notmatch "^(Public|Default|Default User|All Users)$" } |
            ForEach-Object {
                $appsPath = "$($_.FullName)\AppData\Local\Apps\2.0"
                if (-not (Test-Path $appsPath)) { return }
                $scDirs = Get-ChildItem $appsPath -Recurse -Directory -Filter "scre*tion*" -Force -ErrorAction SilentlyContinue
                foreach ($sd in $scDirs) {
                    $hasPayload = (Get-ChildItem $sd.FullName -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "\.config|\.resources|\.exe" }).Count -gt 0
                    if (-not $hasPayload) { continue }
                    $relay = Get-SCRelayFromDir $sd.FullName
                    $trust = if ($relay -match "^\d{1,3}\.") { " [UNKNOWN - IP-based]" } elseif ($relay -match "screenconnect\.com|connectwise\.com") { " [OURS]" } elseif ($relay) { " [UNKNOWN]" } else { "" }

                    $firstCached = try { $sd.CreationTime.ToString("yyyy-MM-dd HH:mm:ss") } catch { "Unknown" }

                    # Last run: newest Prefetch entry whose recorded paths include this ClickOnce folder
                    $folderKey = $sd.Name.ToUpper()
                    $pfHit = $scPrefetch | Where-Object { $_.Text -and $_.Text.Contains($folderKey) } |
                        Sort-Object LastRun -Descending | Select-Object -First 1
                    $lastRunLabel = if ($pfHit) {
                        "Last run: $($pfHit.LastRun.ToString('yyyy-MM-dd HH:mm:ss')) (Prefetch)"
                    } else {
                        # Fallback: newest file written anywhere in the folder
                        $newest = Get-ChildItem $sd.FullName -Recurse -File -Force -ErrorAction SilentlyContinue |
                            Sort-Object LastWriteTime -Descending | Select-Object -First 1
                        if ($newest) { "Last file activity: $($newest.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) (no Prefetch match)" } else { "Last run: Unknown" }
                    }

                    $results += [PSCustomObject]@{
                        Type            = "RMM: ScreenConnect"
                        User            = "ClickOnce (Browser Launch)"
                        Timestamp       = "First cached: $firstCached | $lastRunLabel"
                        Name            = "ScreenConnect"
                        Value           = $sd.FullName
                        SHA1            = if ($relay) { "$relay$trust" } else { "N/A" }
                        SHA256          = "N/A"
                        RemediationType = "File"
                        RemediationPath = $sd.FullName
                    }
                }
            }
    } catch {}

    # URI protocol handler detection - HKLM and HKCU Classes sc-*
    foreach ($hive in @("HKLM:\SOFTWARE\Classes","HKCU:\SOFTWARE\Classes")) {
        try {
            Get-ChildItem $hive -ErrorAction SilentlyContinue |
                Where-Object { $_.PSChildName -like "sc-*" } |
                ForEach-Object {
                    $keyPath = $_.PSPath
                    $lastWrite = try { $_.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") } catch { "Unknown" }
                    $results += [PSCustomObject]@{
                        Type            = "RMM: ScreenConnect"
                        User            = "URI Handler (Registry)"
                        Timestamp       = "Key modified: $lastWrite"
                        Name            = "ScreenConnect"
                        Value           = "$hive\$($_.PSChildName)"
                        SHA1            = "N/A"
                        SHA256          = "N/A"
                        RemediationType = "Registry"
                        RemediationPath = $keyPath
                    }
                }
        } catch {}
    }

    # Temp directory artifacts - one-time/attended sessions
    $tempRoots = @("C:\Windows\Temp\ScreenConnect")
    try {
        Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { $tempRoots += "$($_.FullName)\AppData\Local\Temp\ScreenConnect" }
    } catch {}
    foreach ($tr in ($tempRoots | Where-Object { Test-Path $_ })) {
        try {
            Get-ChildItem $tr -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $relay = Get-SCRelayFromDir $_.FullName
                $trust = if ($relay -match "^\d{1,3}\.") { " [UNKNOWN - IP-based]" } elseif ($relay -match "screenconnect\.com|connectwise\.com") { " [OURS]" } elseif ($relay) { " [UNKNOWN]" } else { "" }
                $installDate = try { $_.CreationTime.ToString("yyyy-MM-dd HH:mm:ss") } catch { "Unknown" }
                $results += [PSCustomObject]@{
                    Type            = "RMM: ScreenConnect"
                    User            = "Temp Artifact (One-Time Session)"
                    Timestamp       = "Created: $installDate"
                    Name            = "ScreenConnect"
                    Value           = $_.FullName
                    SHA1            = if ($relay) { "$relay$trust" } else { "N/A" }
                    SHA256          = "N/A"
                    RemediationType = "File"
                    RemediationPath = $_.FullName
                }
            }
        } catch {}
    }

    # Prefetch evidence - proves a ScreenConnect program ran, even if the binary has since been removed.
    # It does NOT mean someone connected: an installed client starts ScreenConnect.WindowsClient.exe
    # on its own at boot/logon and on session changes. The note on each result says which case applies.
    try {
        Get-ChildItem "C:\Windows\Prefetch" -Filter "SCREENCONNECT*.pf" -ErrorAction SilentlyContinue |
            ForEach-Object {
                $lastExec = try { $_.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") } catch { "Unknown" }

                # Instance ID from the path recorded inside the (decompressed) Prefetch file
                $instanceId = "Unknown"
                $pfText = Get-PrefetchText -Path $_.FullName
                if ($pfText -match 'SCREENCONNECT CLIENT \(([A-F0-9]+)\)') {
                    $instanceId = $Matches[1].ToLower()
                }

                $note = if ($instanceId -ne "Unknown") {
                    $installed = (Test-Path "${env:ProgramFiles(x86)}\ScreenConnect Client ($instanceId)") -or (Test-Path "$env:ProgramFiles\ScreenConnect Client ($instanceId)")
                    if ($installed) {
                        "Installed client present - it runs on its own at startup/logon, so this is not evidence of a session. Check Session History for connections."
                    } else {
                        "Client no longer installed - execution confirmed even though the binary is gone. Check Session History and the relay of any remaining clients."
                    }
                } elseif ($pfText) {
                    "Ran from outside an installed client folder (e.g. ClickOnce or one-time session). Execution only - check Session History and Browser History."
                } else {
                    "Execution only (Prefetch file could not be read) - does not by itself mean a session took place."
                }

                $results += [PSCustomObject]@{
                    Type            = "RMM: ScreenConnect"
                    User            = "Prefetch Evidence"
                    Timestamp       = "Last run (Prefetch): $lastExec"
                    Name            = "ScreenConnect"
                    Value           = "$($_.FullName) | Instance ID: $instanceId | $note"
                    SHA1            = "N/A"
                    SHA256          = "N/A"
                    RemediationType = "File"
                    RemediationPath = $_.FullName
                }
            }
    } catch {}

    if ($results.Count -gt 0) {
        $scFound = $results | Where-Object { $_.Type -like "RMM: ScreenConnect*" } | Select-Object -First 1
        $loopParams = @{ items = $results; title = "RMM SOFTWARE HUNT RESULTS" }
        if ($scFound) { $loopParams['showSCOption'] = $true }
        # Results and Session History loop: [S] opens history, [B] in history comes back here.
        # History is built once and cached, and the results list shown on return only contains
        # items that haven't already been remediated.
        $scResults = $null
        $viewItems = $results
        while ($true) {
            $loopParams['items'] = $viewItems
            $loopResult = Process-RemediationLoop @loopParams
            if ($loopResult -ne 'SC_HISTORY') { break }
            $viewItems = @($script:RemediationRemainingItems)

            if ($null -eq $scResults) {
                # How far back Session History looks. The Application log often rolls over before this,
                # in which case the rollover warning below tells you how far back it actually reaches.
                $scHistoryDays = 60
                Show-Banner
                Write-Host "===============================================================" -ForegroundColor DarkCyan
                Write-Host "  SCREENCONNECT SESSION HISTORY  |  Last $scHistoryDays Days" -ForegroundColor Yellow
                Write-Host "===============================================================" -ForegroundColor DarkCyan
                Write-Host "[*] Searching Application log for ScreenConnect events (all clients, incl. removed)..." -ForegroundColor DarkGray

                # Query the Application log directly and match ScreenConnect by provider name, rather
                # than using Get-WinEvent -ProviderName. -ProviderName only works for clients that are
                # still registered, so history from uninstalled/removed clients would be missed, and a
                # single broken registration (e.g. a sloppily removed rogue client) made the whole
                # query fail and return nothing.
                $scEvents = $null
                try {
                    $scEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = (Get-Date).AddDays(-$scHistoryDays) } -ErrorAction Stop |
                        Where-Object {
                            $_.ProviderName -like "*ScreenConnect*" -and
                            $_.Id -ne 20 -and
                            -not ($_.Message -like "*SocketException*")
                        } | Sort-Object TimeCreated -Descending)
                } catch {}

                if (-not $scEvents -or $scEvents.Count -eq 0) {
                    Write-Host "[-] No ScreenConnect event log activity found in the last $scHistoryDays days." -ForegroundColor Red

                    # Diagnostics - help tell a genuine "no activity" apart from a rolled-over log
                    $oldestApp = $null
                    try { $oldestApp = (Get-WinEvent -LogName Application -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated } catch {}
                    if ($oldestApp) {
                        Write-Host "    Application log goes back to: $($oldestApp.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor DarkGray
                        if ($oldestApp -gt (Get-Date).AddDays(-$scHistoryDays)) {
                            Write-Host "    [!] Log has rolled over - it holds less than $scHistoryDays days, so older activity may be gone." -ForegroundColor Yellow
                        }
                    }
                    $scProviders = @(Get-WinEvent -ListProvider "*ScreenConnect*" -ErrorAction SilentlyContinue)
                    Write-Host "    Registered ScreenConnect event sources: $($scProviders.Count)" -ForegroundColor DarkGray
                    if ($scProviders.Count -eq 0) {
                        Write-Host "    No ScreenConnect client is registered to log events here (none installed, or all removed)." -ForegroundColor DarkGray
                    } else {
                        Write-Host "    A client is registered but logged nothing in the retained window - likely no remote sessions took place." -ForegroundColor DarkGray
                    }
                    Pause
                    continue   # back to the RMM results
                }

                Write-Host "[+] Found $($scEvents.Count) event(s)" -ForegroundColor Green
                Write-Host ""

                $scResults = [System.Collections.Generic.List[PSCustomObject]]::new()
                foreach ($evt in $scEvents) {
                    $msg = $evt.Message

                    # If the client that wrote this event has been uninstalled, Windows can no longer
                    # render the message text. Fall back to the raw event data so the entry still shows.
                    $providerGone = $false
                    if (-not $msg -or $msg -match 'description for Event ID .* cannot be found') {
                        $providerGone = $true
                        $msg = (@($evt.Properties | ForEach-Object { $_.Value }) | Where-Object { "$_".Trim() }) -join "`n"
                        if (-not $msg) { $msg = "(no event data)" }
                    }

                    # Split message into clean lines
                    $msgLines = $msg -split "`r?`n" | Where-Object { $_.Trim() -ne "" } | ForEach-Object { $_.Trim() }

                    # First line is the action - also grab second line if present (e.g. filename on next line)
                    $firstLine = if ($msgLines.Count -gt 0) { $msgLines[0].TrimEnd("|").Trim() } else { "-" }
                    if ($msgLines.Count -gt 1 -and $msgLines[1] -notmatch '^(Version|Executable Path|Relay Server|Instance Fingerprint):') {
                        $firstLine = "$firstLine $($msgLines[1].Trim())"
                    }

                    # Extract Executable Path and Relay Server from subsequent lines
                    $scExe = "-"
                    $scRelay = "-"
                    foreach ($line in $msgLines) {
                        if ($line -match "^Executable Path:\s*(.+)$") { $scExe = $Matches[1].Trim() }
                        if ($line -match "^Relay Server:\s*(.+)$") { $scRelay = $Matches[1].Trim().TrimEnd("/") }
                    }

                    # Client no longer installed: identify the instance from the provider name instead
                    if ($providerGone -and $scExe -eq "-") {
                        $scExe = "$($evt.ProviderName) [client no longer installed]"
                    }

                    $displayValue = "SC:$firstLine|EXE:$scExe|RELAY:$scRelay"

                    # If ScreenConnect logged "executed command of length: X", cross-reference
                    # the PowerShell 4104 log at the same timestamp to get the actual command
                    $ps4104 = ""
                    if ($firstLine -match 'executed command of length') {
                        try {
                            $tStart = $evt.TimeCreated.AddSeconds(-30)
                            $tEnd   = $evt.TimeCreated.AddSeconds(30)
                            $psEvts = Get-WinEvent -FilterHashtable @{
                                LogName   = 'Microsoft-Windows-PowerShell/Operational'
                                Id        = 4104
                                StartTime = $tStart
                                EndTime   = $tEnd
                            } -MaxEvents 5 -ErrorAction Stop
                            if ($psEvts) {
                                $block = $psEvts[0].Properties[2].Value
                                if ($block -and $block.Trim().Length -gt 0) {
                                    $ps4104 = if ($block.Length -gt 500) {
                                        $block.Substring(0, 500) + "... [$($block.Length - 500) more chars]"
                                    } else { $block }
                                }
                            }
                        } catch {}

                        # Also check classic PS log (ID 600) for HostApplication with EncodedCommand
                        if (-not $ps4104) {
                            try {
                                $tStart = $evt.TimeCreated.AddSeconds(-30)
                                $tEnd   = $evt.TimeCreated.AddSeconds(30)
                                $ps600 = Get-WinEvent -FilterHashtable @{
                                    LogName   = 'Windows PowerShell'
                                    Id        = @(400, 600)
                                    StartTime = $tStart
                                    EndTime   = $tEnd
                                } -MaxEvents 10 -ErrorAction Stop
                                foreach ($p6 in $ps600) {
                                    $p6msg = try { $p6.Message } catch { "" }
                                    if ($p6msg -match 'HostApplication=(.+?)[\r\n]') {
                                        $hostApp = $Matches[1].Trim()
                                        if ($hostApp -match '-EncodedCommand\s+([A-Za-z0-9+/=]+)') {
                                            $ps4104 = "[Encoded] $($Matches[1])"
                                            break
                                        } elseif ($hostApp -notmatch '(?i)riposte|SentinelRSH') {
                                            $ps4104 = if ($hostApp.Length -gt 500) {
                                                $hostApp.Substring(0, 500) + "... [$($hostApp.Length - 500) more chars]"
                                            } else { $hostApp }
                                            break
                                        }
                                    }
                                }
                            } catch {}
                        }
                        if ($ps4104) {
                            $displayValue = "SC:$firstLine|EXE:$scExe|RELAY:$scRelay|PS4104:$ps4104"
                        }
                    }

                    $scResults.Add([PSCustomObject]@{
                        Type            = "ScreenConnect Event"
                        User            = "Session Activity"
                        Timestamp       = "$($evt.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))  [ID $($evt.Id)]"
                        Name            = $firstLine
                        Value           = $displayValue
                        SHA1            = "N/A"
                        SHA256          = "N/A"
                        RemediationType = "None"
                        RemediationPath = "N/A"
                    })
                }
            }
                $histResult = Process-RemediationLoop -items $scResults -title "SCREENCONNECT SESSION HISTORY" -noRemediation -showBackOption
                if ($histResult -ne 'BACK') { break }
        }
    } else {
        Write-Host "`n[+] No known RMM software detected on this endpoint." -ForegroundColor Green
        Pause
    }
}

function Get-BrowserNotifications {
    Show-Banner
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "  BROWSER NOTIFICATION PERMISSIONS" -ForegroundColor Yellow
    Write-Host "  Scanning for scareware / spam notification origins" -ForegroundColor DarkGray
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "[*] Scanning browser profiles..." -ForegroundColor Yellow

    $results = @()

    $browserDefs = @(
        @{ Name = "Google Chrome";  LocalPath = "Google\Chrome\User Data";               Type = "Chromium" },
        @{ Name = "Microsoft Edge"; LocalPath = "Microsoft\Edge\User Data";              Type = "Chromium" },
        @{ Name = "Brave";          LocalPath = "BraveSoftware\Brave-Browser\User Data"; Type = "Chromium" },
        @{ Name = "Firefox";        LocalPath = "Mozilla\Firefox\Profiles";              Type = "Firefox"; Roaming = $true }
    )

    $userRoots = @()
    Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch '^(Public|Default|Default User|All Users|TEMP|systemprofile|LocalService|NetworkService)$' } |
        ForEach-Object { $userRoots += $_.FullName }
    if ($env:USERPROFILE -and ($userRoots -notcontains $env:USERPROFILE)) { $userRoots += $env:USERPROFILE }

    foreach ($userRoot in $userRoots) {
        $userName = Split-Path $userRoot -Leaf

        foreach ($browser in $browserDefs) {
            $appDataSub  = if ($browser.ContainsKey('Roaming') -and $browser.Roaming) { "AppData\Roaming" } else { "AppData\Local" }
            $profileBase = "$userRoot\$appDataSub\$($browser.LocalPath)"
            if (-not (Test-Path $profileBase)) { continue }

            # Collect profile directories
            $profileDirs = @()
            if ($browser.Type -eq "Chromium") {
                if (Test-Path "$profileBase\Default") { $profileDirs += "$profileBase\Default" }
                $profileDirs += Get-ChildItem $profileBase -Directory -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -match '^Profile \d+$' } | ForEach-Object { $_.FullName }
            } else {
                $profileDirs += Get-ChildItem $profileBase -Directory -ErrorAction SilentlyContinue |
                    ForEach-Object { $_.FullName }
            }

            foreach ($profileDir in $profileDirs) {

                if ($browser.Type -eq "Chromium") {
                    # Check both Preferences and Secure Preferences — Edge stores notifications in either
                    $prefFiles = @("$profileDir\Preferences", "$profileDir\Secure Preferences") |
                        Where-Object { Test-Path $_ }

                    $seenOrigins = [System.Collections.Generic.HashSet[string]]::new()

                    foreach ($prefsFile in $prefFiles) {
                    try {
                        $prefs = Get-Content $prefsFile -Raw -ErrorAction Stop | ConvertFrom-Json
                        $notifSection = $prefs.profile.content_settings.exceptions.notifications
                        if (-not $notifSection) { continue }

                        foreach ($prop in $notifSection.PSObject.Properties) {
                            $origin  = $prop.Name -replace ',\d+$', ''  # strip Chrome's ",1" suffix
                            $setting = $prop.Value.setting

                            # 1 = Allow, 2 = Block, 3 = Ask — we only care about Allow
                            if ($setting -ne 1) { continue }

                            # Deduplicate across both pref files
                            if (-not $seenOrigins.Add($origin)) { continue }

                            # Flag suspicious origins
                            $suspicious = $false
                            $reason = ""
                            if ($origin -match '^https?://\d+\.\d+\.\d+\.\d+') { $suspicious = $true; $reason = "IP address origin" }
                            elseif ($origin -notmatch '^https://') { $suspicious = $true; $reason = "Non-HTTPS origin" }
                            elseif ($origin -match '[a-z0-9]{12,}\.(xyz|top|click|surf|buzz|gq|tk|ml|cf|ga|icu|cyou|life)') { $suspicious = $true; $reason = "Suspicious TLD / random domain" }
                            elseif ($origin -match 'push|notify|alert|news|update|win|prize|reward|free|click') { $suspicious = $true; $reason = "Scareware keyword in domain" }

                            $results += [PSCustomObject]@{
                                Type            = "Notification: $($browser.Name)"
                                User            = $userName
                                Timestamp       = if ($suspicious) { "SUSPICIOUS: $reason" } else { "Allowed" }
                                Name            = $origin
                                Value           = "Browser: $($browser.Name) | Profile: $(Split-Path $profileDir -Leaf) | Status: Allowed"
                                SHA1            = "N/A"
                                SHA256          = "N/A"
                                RemediationType = "ChromiumNotification"
                                RemediationPath = "$prefsFile|$($prop.Name)"
                            }
                        }
                    } catch { continue }
                    } # end foreach prefFiles

                } elseif ($browser.Type -eq "Firefox") {
                    # Firefox stores permissions in permissions.sqlite
                    $permDb = "$profileDir\permissions.sqlite"
                    if (-not (Test-Path $permDb)) { continue }

                    $tempDb = "$env:TEMP\riposte_perm_$([System.IO.Path]::GetRandomFileName()).db"
                    try {
                        Copy-Item $permDb $tempDb -Force -ErrorAction Stop
                        $dbBytes = [System.IO.File]::ReadAllBytes($tempDb)
                        $dbText  = [System.Text.Encoding]::GetEncoding(28591).GetString($dbBytes)
                        # Extract https:// origins from the binary
                        $originMatches = [regex]::Matches($dbText, 'https?://[a-zA-Z0-9\-._]{4,100}')
                        $seen = [System.Collections.Generic.HashSet[string]]::new()
                        foreach ($m in $originMatches) {
                            $origin = $m.Value.TrimEnd('/')
                            if (-not $seen.Add($origin)) { continue }
                            if ($origin -match 'mozilla|firefox|google|microsoft|apple|amazon') { continue }

                            $suspicious = $false
                            $reason = ""
                            if ($origin -notmatch '^https://') { $suspicious = $true; $reason = "Non-HTTPS" }
                            elseif ($origin -match 'push|notify|alert|news|update|win|prize|reward|free|click') { $suspicious = $true; $reason = "Scareware keyword" }

                            $results += [PSCustomObject]@{
                                Type            = "Notification: Firefox"
                                User            = $userName
                                Timestamp       = if ($suspicious) { "SUSPICIOUS: $reason" } else { "Allowed" }
                                Name            = $origin
                                Value           = "Browser: Firefox | Profile: $(Split-Path $profileDir -Leaf) | Status: Allowed"
                                SHA1            = "N/A"
                                SHA256          = "N/A"
                                RemediationType = "FirefoxNotification"
                                RemediationPath = "$permDb|$origin"
                            }
                        }
                    } catch { }
                    finally { Remove-Item $tempDb -Force -ErrorAction SilentlyContinue }
                }
            }
        }
    }

    if ($results.Count -eq 0) {
        Write-Host "`n[+] No browser notification permissions found." -ForegroundColor Green
        Pause
        return
    }

    # Use custom loop instead of Process-RemediationLoop since remediation is unique here
    $loop = $true
    while ($loop) {
        Show-Banner
        Write-Host "===============================================================" -ForegroundColor DarkCyan
        Write-Host "  BROWSER NOTIFICATION PERMISSIONS" -ForegroundColor Yellow
        Write-Host "  Total: $($results.Count) allowed origin(s) found" -ForegroundColor DarkGray
        Write-Host "===============================================================" -ForegroundColor DarkCyan
        Write-Host ""

        $index = 1
        foreach ($r in $results) {
            $flagColor = if ($r.Timestamp -match "SUSPICIOUS") { "Red" } else { "White" }
            Write-Host "  [$index] " -NoNewline -ForegroundColor Cyan
            Write-Host "$($r.Name)" -ForegroundColor $flagColor
            Write-Host "       Browser : $($r.User) / $($r.Type -replace 'Notification: ','')" -ForegroundColor DarkGray
            Write-Host "       Status  : $($r.Timestamp)" -ForegroundColor $flagColor
            Write-Host ""
            $r | Add-Member -MemberType NoteProperty -Name MenuIndex -Value $index -Force
            $index++
        }

        Write-Host "---------------------------------------------------------------" -ForegroundColor DarkCyan
        Write-Host "  Enter number(s) to REMOVE (e.g. 1,3) | [R] Return to Menu" -ForegroundColor Cyan
        Write-Host "---------------------------------------------------------------" -ForegroundColor DarkCyan
        $choice = Repair-Input (Read-Host " [+] Select Option")

        if ($choice -eq 'R' -or $choice -eq 'r' -or -not $choice) { $loop = $false; return }

        $choices = $choice -split '[,\s;]+' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ }
        if ($choices.Count -eq 0) { Write-Host "[-] Invalid." -ForegroundColor Red; Start-Sleep -Seconds 1; continue }

        $removed = @()
        foreach ($c in $choices) {
            $item = $results | Where-Object { $_.MenuIndex -eq $c }
            if (-not $item) { Write-Host "[-] Index [$c] not found." -ForegroundColor Red; continue }

            Write-Host ""
            Write-Host "  [!] Remove notification permission for: $($item.Name)" -ForegroundColor Yellow
            $confirm = Read-Host "  [?] Confirm? (Y/N)"
            if ($confirm -ne 'Y' -and $confirm -ne 'y') { Write-Host "  [-] Skipped." -ForegroundColor DarkGray; continue }

            $parts = $item.RemediationPath -split '\|', 2
            $filePath = $parts[0]
            $key      = $parts[1]

            if ($item.RemediationType -eq "ChromiumNotification") {
                # Check if browser is running - warn but allow
                $browserProc = Get-Process | Where-Object { $_.MainWindowTitle -or $_.Name -match 'chrome|msedge|brave' } | Select-Object -First 1
                if ($browserProc) {
                    Write-Host "  [!] WARNING: Browser may be running. Close it for changes to persist." -ForegroundColor Yellow
                }
                try {
                    $prefsRaw = Get-Content $filePath -Raw -ErrorAction Stop
                    $prefs    = $prefsRaw | ConvertFrom-Json

                    # Remove the notification entry
                    $notifSection = $prefs.profile.content_settings.exceptions.notifications
                    $notifSection.PSObject.Properties.Remove($key)

                    # Save back - use raw string replacement to preserve JSON structure
                    $newJson = $prefs | ConvertTo-Json -Depth 100 -Compress
                    [System.IO.File]::WriteAllText($filePath, $newJson)
                    Write-Host "  [+] Removed: $($item.Name)" -ForegroundColor Green
                    $removed += $c
                } catch {
                    Write-Host "  [!] Failed: $_" -ForegroundColor Red
                    Write-Host "      If browser is open, close it first and try again." -ForegroundColor DarkGray
                }
            } elseif ($item.RemediationType -eq "FirefoxNotification") {
                Write-Host "  [-] Firefox notification removal requires the browser to be closed." -ForegroundColor Yellow
                Write-Host "      Manual steps: Firefox > Settings > Privacy & Security > Notifications > Remove $($item.Name)" -ForegroundColor DarkGray
            }
        }

        if ($removed.Count -gt 0) {
            $results = $results | Where-Object { $_.MenuIndex -notin $removed }
            if ($results.Count -eq 0) {
                Write-Host "`n[+] All notification permissions removed." -ForegroundColor Green
                Pause
                $loop = $false
            }
        }
    }
}


function Invoke-BrowserHistory {
    Show-Banner
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "  BROWSER HISTORY" -ForegroundColor Yellow
    Write-Host "  Chrome, Edge, Brave, Firefox  |  Requires Windows 10 1709+" -ForegroundColor DarkGray
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host ""

    # Check winsqlite3.dll availability
    if (-not (Test-Path "$env:SystemRoot\System32\winsqlite3.dll")) {
        Write-Host "[-] winsqlite3.dll not found. Windows 10 1709+ required." -ForegroundColor Red
        Pause
        return
    }

    Write-Host "  Timeframe examples: 30m, 1h, 6h, 1d, 7d" -ForegroundColor DarkGray
    Write-Host "  Date range example: 8/2/2026 8:20 to 8/5/2026 13:20" -ForegroundColor DarkGray
    $timeInput = Repair-Input (Read-Host " [?] Enter history timeframe (or Q to cancel)")
    if ($timeInput -eq "Q" -or $timeInput -eq "q") { return }
    if (-not $timeInput) { $timeInput = "24h" }

    $parsedTime = Parse-Timeframe -inputString $timeInput
    if (-not $parsedTime -or -not $parsedTime.StartTime) {
        Write-Host "[-] Invalid timeframe. Defaulting to last 24 hours." -ForegroundColor Yellow
        $parsedTime = @{ StartTime = (Get-Date).AddHours(-24); EndTime = Get-Date }
    }

    Write-Host ""
    Write-Host "  Filter by URL/domain keyword (leave blank for all)" -ForegroundColor DarkGray
    $urlFilter = Repair-Input (Read-Host " [?] URL filter (or ENTER to skip)")

    Write-Host ""
    Write-Host "[*] Scanning browser history..." -ForegroundColor Yellow
    Write-Host "    Range: $($parsedTime.StartTime.ToString('yyyy-MM-dd HH:mm:ss')) to $($parsedTime.EndTime.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor DarkGray

    # Compile winsqlite3 interop if not already loaded
    if (-not ('BH.Sqlite3' -as [type])) {
        Write-Host "[*] Initialising SQLite driver..." -ForegroundColor DarkGray
        try {
            Add-Type -Language CSharp -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Collections.Generic;
namespace BH {
 public static class Sqlite3 {
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_open16",CharSet=CharSet.Unicode)] static extern int Op(string f,out IntPtr d);
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_prepare16_v2",CharSet=CharSet.Unicode)] static extern int Pr(IntPtr d,string s,int n,out IntPtr st,IntPtr t);
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_step")] static extern int Sp(IntPtr s);
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_column_type")] static extern int Ty(IntPtr s,int i);
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_column_text16")] static extern IntPtr Tx(IntPtr s,int i);
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_column_int64")] static extern long I6(IntPtr s,int i);
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_column_count")] static extern int Ct(IntPtr s);
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_errmsg16")] static extern IntPtr Er(IntPtr d);
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_finalize")] static extern int Fi(IntPtr s);
  [DllImport("winsqlite3.dll",EntryPoint="sqlite3_close")] static extern int Cl(IntPtr d);
  public static List<object[]> Query(string file,string sql){
   var rows=new List<object[]>(); IntPtr d=IntPtr.Zero, st=IntPtr.Zero;
   if(Op(file,out d)!=0){ string e=Marshal.PtrToStringUni(Er(d)); Cl(d); throw new Exception("open: "+e); }
   try {
     if(Pr(d,sql,-1,out st,IntPtr.Zero)!=0) throw new Exception("prepare: "+Marshal.PtrToStringUni(Er(d)));
     int c=Ct(st);
     while(Sp(st)==100){ var r=new object[c];
       for(int i=0;i<c;i++) r[i]=(Ty(st,i)==1)?(object)I6(st,i):(Tx(st,i)==IntPtr.Zero?"":Marshal.PtrToStringUni(Tx(st,i)));
       rows.Add(r); }
   } finally { if(st!=IntPtr.Zero) Fi(st); Cl(d); }
   return rows;
  }
 }
}
'@
        } catch {
            Write-Host "[-] Failed to compile SQLite driver: $_" -ForegroundColor Red
            Pause
            return
        }
    }

    $EPOCH = @{
        chromium = [datetime]::SpecifyKind([datetime]::new(1601,1,1),[System.DateTimeKind]::Utc)
        firefox  = [datetime]::SpecifyKind([datetime]::new(1970,1,1),[System.DateTimeKind]::Utc)
    }
    $CORE    = @{'0'='Link';'1'='Typed';'2'='AutoBookmark';'4'='ManualSubframe';'5'='Generated';'7'='FormSubmit';'8'='Reload'}
    $DLSTATE = @{'0'='InProgress';'1'='Complete';'2'='Cancelled';'3'='Interrupted';'4'='Interrupted'}
    $script:BH_CORE    = $CORE
    $script:BH_DLSTATE = $DLSTATE

    $sUtc = $parsedTime.StartTime.ToUniversalTime()
    $eUtc = $parsedTime.EndTime.ToUniversalTime()
    $bound = @{}
    foreach ($k in $EPOCH.Keys) {
        $bound[$k] = @(
            [int64]((($sUtc - $EPOCH[$k]).Ticks) / 10),
            [int64]((($eUtc - $EPOCH[$k]).Ticks) / 10)
        )
    }

    $browsers = @(
        @{ Name='Chrome';  Family='chromium'; Path='AppData\Local\Google\Chrome\User Data' }
        @{ Name='Edge';    Family='chromium'; Path='AppData\Local\Microsoft\Edge\User Data' }
        @{ Name='Brave';   Family='chromium'; Path='AppData\Local\BraveSoftware\Brave-Browser\User Data' }
        @{ Name='Firefox'; Family='firefox';  Path='AppData\Roaming\Mozilla\Firefox\Profiles' }
    )
    $dbName = @{ chromium='History'; firefox='places.sqlite' }
    $qHist = @{
        chromium = "SELECT v.visit_time,u.url,u.title,u.visit_count,v.visit_duration,v.transition & 255 FROM visits v JOIN urls u ON u.id=v.url WHERE v.visit_time BETWEEN {0} AND {1} ORDER BY v.visit_time;"
        firefox  = "SELECT h.visit_date,p.url,p.title,p.visit_count,0,h.visit_type FROM moz_historyvisits h JOIN moz_places p ON p.id=h.place_id WHERE h.visit_date BETWEEN {0} AND {1} ORDER BY h.visit_date;"
    }
    $qDown = "SELECT start_time,target_path,received_bytes,total_bytes,state,tab_url,mime_type FROM downloads WHERE start_time BETWEEN {0} AND {1} ORDER BY start_time;"

    $work = Join-Path $env:TEMP ("bh_" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $work -Force -ErrorAction SilentlyContinue | Out-Null

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()

    try {
        $users = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notmatch '^(Public|Default|Default User|All Users|TEMP|systemprofile|LocalService|NetworkService)$' }

        foreach ($user in $users) {
            foreach ($b in $browsers) {
                $root = Join-Path $user.FullName $b.Path
                if (-not (Test-Path $root -ErrorAction SilentlyContinue)) { continue }
                Write-Host "[*] Scanning $($user.Name)\$($b.Name)..." -ForegroundColor DarkGray

                $fam = $b.Family
                $hSql = $qHist[$fam] -f $bound[$fam][0], $bound[$fam][1]

                Get-ChildItem $root -Recurse -Depth 1 -Filter $dbName[$fam] -File -ErrorAction SilentlyContinue | ForEach-Object {
                    $dbFile = $_
                    $prof = if ($dbFile.Directory.FullName -eq $root) { 'Default' } else { $dbFile.Directory.Name }
                    $copy = Join-Path $work ([guid]::NewGuid().ToString("N"))

                    try {
                        # Copy DB + WAL/SHM sidecar files
                        # Uses cmd /c copy as fallback since browsers like Edge hold locks that block .NET IO
                        foreach ($ext in @('','-wal','-shm')) {
                            $src = $dbFile.FullName + $ext
                            if (Test-Path $src -ErrorAction SilentlyContinue) {
                                $dst = $copy + $ext
                                $copied = $false
                                # Attempt 1: .NET with ReadWrite share (works for most browsers)
                                try {
                                    $fs = [IO.File]::Open($src,'Open','Read','ReadWrite')
                                    try { $bytes = [byte[]]::new($fs.Length); [void]$fs.Read($bytes,0,$bytes.Length) }
                                    finally { $fs.Close() }
                                    [IO.File]::WriteAllBytes($dst, $bytes)
                                    $copied = $true
                                } catch {}
                                # Attempt 2: cmd /c copy bypasses most application-level locks
                                if (-not $copied) {
                                    try {
                                        $result = & cmd /c copy /y "`"$src`"" "`"$dst`"" 2>&1
                                        if (Test-Path $dst) { $copied = $true }
                                    } catch {}
                                }
                                if (-not $copied -and $ext -eq '') { throw [Exception]"Could not copy database (browser may be holding an exclusive lock)" }
                            }
                        }

                        $hits = [BH.Sqlite3]::Query($copy, $hSql)
                        foreach ($r in $hits) {
                            $t = $EPOCH[$fam].AddTicks([int64]$r[0] * 10).ToLocalTime()
                            $coreKey = "$([int]$r[5])"
                            $core = if ($script:BH_CORE.ContainsKey($coreKey)) { $script:BH_CORE[$coreKey] } else { "Type$coreKey" }
                            $rows.Add([PSCustomObject]@{
                                Time       = $t
                                User       = $user.Name
                                Browser    = "$($b.Name)\$prof"
                                Kind       = 'Visit'
                                Name       = if ($r[2]) { [string]$r[2] } else {
                                                try { $uri = [uri]([string]$r[1]); "$($uri.Host)$($uri.AbsolutePath)".TrimEnd('/') } catch { [string]$r[1] }
                                             }
                                URL        = [string]$r[1]
                                Transition = $core
                                Duration   = [math]::Round(([int64]$r[4])/1e6,1)
                                Visits     = [int64]$r[3]
                                Bytes      = $null
                            })
                        }

                        # Downloads (Chromium only)
                        if ($fam -eq 'chromium') {
                            try {
                                $dSql = $qDown -f $bound[$fam][0], $bound[$fam][1]
                                foreach ($d in [BH.Sqlite3]::Query($copy, $dSql)) {
                                    $rows.Add([PSCustomObject]@{
                                        Time       = $EPOCH[$fam].AddTicks([int64]$d[0]*10).ToLocalTime()
                                        User       = $user.Name
                                        Browser    = "$($b.Name)\$prof"
                                        Kind       = 'DOWNLOAD'
                                        Name       = [string]$d[6]
                                        URL        = [string]$d[1]
                                        Transition = if ($script:BH_DLSTATE.ContainsKey("$([int]$d[4])")) { $script:BH_DLSTATE["$([int]$d[4])"] } else { "Unknown" }
                                        Duration   = $null
                                        Visits     = $null
                                        Bytes      = [int64]$d[2]
                                    })
                                }
                            } catch {}
                        }
                    } catch { Write-Host "    [-] $($b.Name) ($($user.Name)): $($_.Exception.Message)" -ForegroundColor Yellow }
                }
            }
        }
    } finally {
        Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    }

    $out = @($rows | Sort-Object Time -Descending)
    if ($urlFilter) {
        $out = @($out | Where-Object { $_.URL -match [regex]::Escape($urlFilter) })
    }

    # Filter Bing click-redirect tracking URLs (bing.com/ck/a?! - not the actual destination)
    $out = @($out | Where-Object { $_.URL -notmatch 'bing\.com/ck/a\?!' })

    # Deduplicate: normalize URL by stripping tracking params, then dedup by user+normalURL+timestamp
    $seenKeys = [System.Collections.Generic.HashSet[string]]::new()
    $out = @($out | Where-Object {
        # Strip common tracking/session params before comparing
        $normUrl = $_.URL -replace '[?&](sei|sca_esv|udm|fbs|gs_lcrp|gs_lp|sourceid|source|ved|uact|sclient|oq|aq|aqi|aql|gs_l|pbx|bav|bih|biw|ei|emsg|noj|num|prmd|prmdo|rlz|sa|sout|spell|tbo|tbs|ved|cvid|gs_lcrp|pglt|sk|sc|pq|qs|FORM|PC|sp|lq|ntref|ajf)=[^&]*', ''
        $normUrl = $normUrl.TrimEnd('?&')
        $key = "$($_.User)|$normUrl|$($_.Time.ToString('yyyy-MM-dd HH:mm:ss'))"
        $seenKeys.Add($key)
    })

    if ($out.Count -eq 0) {
        Write-Host "[-] No browser history found in the selected timeframe." -ForegroundColor Red
        Pause
        return
    }

    # Build results for Process-RemediationLoop
    $results = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($e in $out) {
        $valueStr = if ($e.Kind -eq 'DOWNLOAD') {
            "DOWNLOAD:$($e.Transition)|FILE:$($e.URL)|SIZE:$(if($e.Bytes){"$([math]::Round($e.Bytes/1MB,2)) MB"}else{"Unknown"})"
        } else {
            "VISIT:$($e.Transition)|DUR:$($e.Duration)|COUNT:$($e.Visits)|URL:$($e.URL)"
        }


        $results.Add([PSCustomObject]@{
            Type            = "Browser History"
            User            = $e.User
            Timestamp       = $e.Time.ToString("yyyy-MM-dd HH:mm:ss")
            Name            = "$($e.Kind): $($e.Name)"
            Value           = "$valueStr"
            SHA1            = "N/A"
            SHA256          = "N/A"
            RemediationType = "None"
            RemediationPath = "N/A"
            Browser         = $e.Browser
        })
    }

    Process-RemediationLoop -items $results -title "BROWSER HISTORY$(if($urlFilter){" | Filter: $urlFilter"})" -noRemediation
}


function Get-BrowserForensics {
    Show-Banner
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host "  BROWSER FORENSICS" -ForegroundColor Yellow
    Write-Host "  Chrome, Edge, Brave, Firefox" -ForegroundColor DarkGray
    Write-Host "===============================================================" -ForegroundColor DarkCyan
    Write-Host ""
    Write-Host "  [" -NoNewline -ForegroundColor White; Write-Host "1" -NoNewline -ForegroundColor Cyan; Write-Host "]  Browser Extensions" -ForegroundColor White
    Write-Host "       Name, version, source, permissions, install date" -ForegroundColor DarkGray
    Write-Host "  [" -NoNewline -ForegroundColor White; Write-Host "2" -NoNewline -ForegroundColor Cyan; Write-Host "]  Notification Permissions" -ForegroundColor White
    Write-Host "       Detect and remove scareware/spam notification origins" -ForegroundColor DarkGray
    Write-Host "  [" -NoNewline -ForegroundColor White; Write-Host "3" -NoNewline -ForegroundColor Cyan; Write-Host "]  Browser History" -ForegroundColor White
    Write-Host "       URLs, downloads, timestamps across Chrome, Edge, Brave, Firefox" -ForegroundColor DarkGray
    Write-Host ""

    $subChoice = Repair-Input (Read-Host " [?] Select an option (or Q to cancel)")
    if ($subChoice -eq 'Q' -or $subChoice -eq 'q') { return }
    if ($subChoice -notin @('1','2','3')) {
        Write-Host "[-] Invalid selection." -ForegroundColor Red
        Start-Sleep -Seconds 1
        return
    }

    if ($subChoice -eq '2') {
        Get-BrowserNotifications
        return
    }

    if ($subChoice -eq '3') {
        Invoke-BrowserHistory
        return
    }

    # Extensions only from here
    $results = @()

    $browserDefs = @(
        @{ Name = "Google Chrome";   LocalPath = "Google\Chrome\User Data";               ExtFolder = "Extensions"; Type = "Chromium" },
        @{ Name = "Microsoft Edge";  LocalPath = "Microsoft\Edge\User Data";              ExtFolder = "Extensions"; Type = "Chromium" },
        @{ Name = "Brave";           LocalPath = "BraveSoftware\Brave-Browser\User Data"; ExtFolder = "Extensions"; Type = "Chromium" },
        @{ Name = "Firefox";         LocalPath = "Mozilla\Firefox\Profiles";              ExtFolder = "extensions"; Type = "Firefox"; Roaming = $true }
    )

    $userRoots = @()
    Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch '^(Public|Default|Default User|All Users|TEMP|systemprofile|LocalService|NetworkService)$' } |
        ForEach-Object { $userRoots += $_.FullName }
    if ($env:USERPROFILE -and ($userRoots -notcontains $env:USERPROFILE)) { $userRoots += $env:USERPROFILE }

    Write-Host "[*] Scanning $($userRoots.Count) user profile(s)..." -ForegroundColor DarkGray

    foreach ($userRoot in $userRoots) {
        $userName = Split-Path $userRoot -Leaf

        foreach ($browser in $browserDefs) {
            $appDataSub  = if ($browser.ContainsKey('Roaming') -and $browser.Roaming) { "AppData\Roaming" } else { "AppData\Local" }
            $profileBase = "$userRoot\$appDataSub\$($browser.LocalPath)"
            if (-not (Test-Path $profileBase)) { continue }

            $profileDirs = @()
            if ($browser.Type -eq "Chromium") {
                if (Test-Path "$profileBase\Default") { $profileDirs += "$profileBase\Default" }
                $profileDirs += Get-ChildItem $profileBase -Directory -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -match '^Profile \d+$' } | ForEach-Object { $_.FullName }
            } else {
                $profileDirs += Get-ChildItem $profileBase -Directory -ErrorAction SilentlyContinue |
                    ForEach-Object { $_.FullName }
            }

            foreach ($profileDir in $profileDirs) {
                $extBase = "$profileDir\$($browser.ExtFolder)"
                if (-not (Test-Path $extBase)) { continue }

                if ($browser.Type -eq "Chromium") {
                    $extFolders = Get-ChildItem $extBase -Directory -ErrorAction SilentlyContinue
                    foreach ($extDir in $extFolders) {
                        $versionDir = Get-ChildItem $extDir.FullName -Directory -ErrorAction SilentlyContinue |
                            Sort-Object Name -Descending | Select-Object -First 1
                        $manifestPath = if ($versionDir) { "$($versionDir.FullName)\manifest.json" } else { "$($extDir.FullName)\manifest.json" }
                        if (-not (Test-Path $manifestPath)) { continue }
                        try {
                            $manifest   = Get-Content $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json
                            $extVersion = $manifest.version
                            $rawName    = $manifest.name
                            if ($rawName -match '^__MSG_(.+)__$') {
                                $msgKey     = $Matches[1]
                                $resolved   = $null
                                $localeBase = if ($versionDir) { "$($versionDir.FullName)\_locales" } else { "$($extDir.FullName)\_locales" }
                                foreach ($locale in @('en_US','en')) {
                                    $msgFile = "$localeBase\$locale\messages.json"
                                    if (Test-Path $msgFile) {
                                        try {
                                            $msgs  = Get-Content $msgFile -Raw | ConvertFrom-Json
                                            $match = $msgs.PSObject.Properties | Where-Object { $_.Name -ieq $msgKey } | Select-Object -First 1
                                            if ($match) { $resolved = $match.Value.message; break }
                                        } catch {}
                                    }
                                }
                                if (-not $resolved) {
                                    $firstLocale = Get-ChildItem $localeBase -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
                                    if ($firstLocale) {
                                        $msgFile = "$($firstLocale.FullName)\messages.json"
                                        if (Test-Path $msgFile) {
                                            try {
                                                $msgs  = Get-Content $msgFile -Raw | ConvertFrom-Json
                                                $match = $msgs.PSObject.Properties | Where-Object { $_.Name -ieq $msgKey } | Select-Object -First 1
                                                if ($match) { $resolved = $match.Value.message }
                                            } catch {}
                                        }
                                    }
                                }
                                $extName = if ($resolved) { $resolved } else { "ID: $($extDir.Name)" }
                            } else {
                                $extName = if ($rawName) { $rawName } else { "ID: $($extDir.Name)" }
                            }

                            $perms       = if ($manifest.permissions) { ($manifest.permissions | Where-Object { $_ -is [string] }) -join ", " } else { "None" }
                            $installDate = try { (Get-Item $extDir.FullName).CreationTime.ToString("yyyy-MM-dd HH:mm:ss") } catch { "Unknown" }
                            $source      = if ($manifest.update_url -match "edge\.microsoft") { "Edge Add-ons Store" }
                                           elseif ($manifest.update_url -match "google|gstatic") {
                                               if ($browser.Name -eq "Microsoft Edge") { "Chrome Web Store (via Edge)" } else { "Chrome Web Store" }
                                           }
                                           elseif ($manifest.update_url) { "External: $($manifest.update_url)" }
                                           else { "Sideloaded / Unpacked" }

                            $results += [PSCustomObject]@{
                                Type            = "Extension"
                                User            = $userName
                                Timestamp       = "Installed: $installDate"
                                Name            = "$extName (v$extVersion)"
                                Value           = "Browser: $($browser.Name) | ID: $($extDir.Name) | Source: $source | Perms: $perms"
                                SHA1            = "N/A"
                                SHA256          = "N/A"
                                RemediationType = "File"
                                RemediationPath = $extDir.FullName
                            }
                        } catch { continue }
                    }
                } elseif ($browser.Type -eq "Firefox") {
                    $extJson = "$profileDir\extensions.json"
                    if (Test-Path $extJson) {
                        try {
                            $extData = Get-Content $extJson -Raw | ConvertFrom-Json
                            foreach ($addon in $extData.addons) {
                                if ($addon.type -ne "extension") { continue }
                                $perms       = if ($addon.userPermissions.permissions) { $addon.userPermissions.permissions -join ", " } else { "None" }
                                $installDate = try { ([datetime]"1970-01-01").AddMilliseconds($addon.installDate).ToString("yyyy-MM-dd HH:mm:ss") } catch { "Unknown" }
                                $source      = if ($addon.sourceURI -match "addons.mozilla") { "Firefox Add-ons Store" }
                                               elseif ($addon.foreignInstall) { "Sideloaded / External" }
                                               else { "Unknown" }
                                $results += [PSCustomObject]@{
                                    Type            = "Extension"
                                    User            = $userName
                                    Timestamp       = "Installed: $installDate"
                                    Name            = "$($addon.defaultLocale.name) (v$($addon.version))"
                                    Value           = "Browser: Firefox | ID: $($addon.id) | Source: $source | Perms: $perms"
                                    SHA1            = "N/A"
                                    SHA256          = "N/A"
                                    RemediationType = "File"
                                    RemediationPath = $addon.path
                                }
                            }
                        } catch { }
                    }
                }
            }
        }
    }

    if ($results.Count -gt 0) {
        Process-RemediationLoop -items $results -title "BROWSER EXTENSIONS"
    } else {
        Write-Host "`n[-] No browser extensions found." -ForegroundColor Red
        Pause
    }
}

function Get-SystemInfo {
    Show-Banner
    $confirm = Read-Host " [?] Press ENTER to begin scan or Q to cancel"
    if ($confirm -eq 'Q' -or $confirm -eq 'q') { return }
    Write-Host "=== SYSTEM & OS BASELINE ===" -ForegroundColor Magenta
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $uptime = (Get-Date) - $os.LastBootUpTime

    Write-Host " Hostname      : $($cs.Name)" -ForegroundColor Cyan
    Write-Host " Domain/WG     : $($cs.Domain)" -ForegroundColor Cyan
    Write-Host " OS Version    : $($os.Caption) ($($os.OSArchitecture))" -ForegroundColor Cyan
    Write-Host " Build Number  : $($os.BuildNumber)" -ForegroundColor Cyan
    Write-Host " Install Date  : $($os.InstallDate.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor Cyan
    Write-Host " System Uptime : $($uptime.Days) Days, $($uptime.Hours) Hours, $($uptime.Minutes) Minutes" -ForegroundColor Cyan

    Write-Host "`n=== SECURITY POSTURE ===" -ForegroundColor Magenta
    $av = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntivirusProduct -ErrorAction SilentlyContinue
    if ($av) {
        foreach ($product in $av) { Write-Host " Antivirus     : $($product.displayName)" -ForegroundColor Green }
    } else {
        Write-Host " Antivirus     : No WMI SecurityCenter AV found (Check Defender/EDR manually)" -ForegroundColor DarkGray
    }
    
    $fw = Get-NetFirewallProfile | Where-Object Enabled -eq $true
    $fwActive = if ($fw) { ($fw.Name -join ", ") } else { "ALL DISABLED" }
    $fwColor = if ($fw) { "Green" } else { "Red" }
    Write-Host " Active FW     : $fwActive" -ForegroundColor $fwColor

    Write-Host "`n=== NETWORK CONFIGURATION ===" -ForegroundColor Magenta
    $netAdapters = Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled -eq $true }
    foreach ($adapter in $netAdapters) {
        Write-Host " Adapter       : $($adapter.Description)" -ForegroundColor Cyan
        Write-Host "   IP Address  : $($adapter.IPAddress -join ', ')" -ForegroundColor DarkGray
        Write-Host "   MAC Address : $($adapter.MACAddress)" -ForegroundColor DarkGray
        Write-Host "   Gateway     : $($adapter.DefaultIPGateway -join ', ')" -ForegroundColor DarkGray
    }

    Write-Host "`n=== PRIVILEGED ACCOUNTS (LOCAL ADMINS) ===" -ForegroundColor Magenta
    $adminGroup = Get-LocalGroup | Where-Object SID -eq 'S-1-5-32-544'
    $admins = Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction SilentlyContinue
    if ($admins) {
        foreach ($admin in $admins) {
            Write-Host " User/Group    : $($admin.Name) ($($admin.ObjectClass))" -ForegroundColor Yellow
        }
    } else {
        Write-Host " [!] Could not enumerate Local Administrators." -ForegroundColor Red
    }

    Write-Host "`n=== ACTIVE USER SESSIONS ===" -ForegroundColor Magenta
    $quserOutput = quser 2>&1
    if ($LASTEXITCODE -eq 0) {
        $quserOutput | ForEach-Object { Write-Host " $_" -ForegroundColor Cyan }
    } else {
        Write-Host " No active RDP/Console sessions found." -ForegroundColor DarkGray
    }

    Write-Host "`n---------------------------------------------------------------" -ForegroundColor DarkCyan
    Write-Host " [C] View Active Network Connections (Listening & Established)" -ForegroundColor White
    Write-Host " [D] View DNS Resolver Cache (Recent Network Lookups)" -ForegroundColor White
    Write-Host " [R] Return to Main Menu" -ForegroundColor White
    
    $sysChoice = Read-Host " [?] Select an option"
    if ($sysChoice -eq 'C') {
        Write-Host "`n=== ACTIVE NETWORK CONNECTIONS ===" -ForegroundColor Magenta
        $procMap = @{}
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $procMap[[int]$_.ProcessId] = $_.Name }

        $connections = $null
        try {
            $connections = Get-NetTCPConnection -ErrorAction Stop | Where-Object State -in @('Established','Listen')
        } catch {}

        if ($connections) {
            $connections | ForEach-Object {
                $pid2 = [int]$_.OwningProcess
                $procName = if ($procMap.ContainsKey($pid2)) { $procMap[$pid2] } else { "Unknown" }
                [PSCustomObject]@{
                    State         = $_.State
                    LocalAddress  = "$($_.LocalAddress):$($_.LocalPort)"
                    RemoteAddress = "$($_.RemoteAddress):$($_.RemotePort)"
                    PID           = $pid2
                    Process       = $procName
                }
            } | Sort-Object State, Process |
            Format-Table State, LocalAddress, RemoteAddress, PID, Process -AutoSize | Out-String | Write-Host
        } else {
            # Fallback to netstat which works in all shell contexts
            Write-Host "[*] Using netstat fallback..." -ForegroundColor DarkGray
            $netstatOutput = netstat -ano 2>$null
            $netstatLines = $netstatOutput | Where-Object { $_ -match 'ESTABLISHED|LISTENING' }
            foreach ($line in $netstatLines) {
                if ($line -match '^\s*(TCP|UDP)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)') {
                    $proto    = $Matches[1]
                    $local    = $Matches[2]
                    $remote   = $Matches[3]
                    $state    = $Matches[4]
                    $pid3     = [int]$Matches[5]
                    $procName = if ($procMap.ContainsKey($pid3)) { $procMap[$pid3] } else { "PID $pid3" }
                    Write-Host ("  {0,-12} {1,-28} {2,-28} {3,-6} {4}" -f $state, $local, $remote, $pid3, $procName) -ForegroundColor Green
                }
            }
        }
        Pause
    } elseif ($sysChoice -eq 'D') {
        Write-Host "`n=== DNS RESOLVER CACHE ===" -ForegroundColor Magenta
        Get-DnsClientCache | Select-Object Entry, RecordName, RecordType, Status |
            Format-Table -AutoSize | Out-String | Write-Host
        Pause
    }
}

function Show-Menu {
    Show-Banner
    Write-Host "  THREAT HUNTING  |  La Traque des Menaces" -ForegroundColor Yellow
    Write-Host "  ---------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  [1]  Hunt for Persistence" -ForegroundColor White
    Write-Host "       Registry Run Keys, Scheduled Tasks, Startup, Services" -ForegroundColor DarkGray
    Write-Host "  [2]  Global Keyword Hunt" -ForegroundColor White
    Write-Host "       Registry, Tasks, Services, Processes, File System" -ForegroundColor DarkGray
    Write-Host "  [3]  RMM Software Hunt" -ForegroundColor White
    Write-Host "       Detect AnyDesk, ScreenConnect, TeamViewer, and 50+ RMM tools" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  EXECUTION & PROCESS ANALYSIS  |  Execution & Processus" -ForegroundColor Yellow
    Write-Host "  ---------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  [4]  PowerShell Execution History" -ForegroundColor White
    Write-Host "       Event Log (ID 4104) with timeframe filter" -ForegroundColor DarkGray
    Write-Host "  [5]  Broad Event Log Search" -ForegroundColor White
    Write-Host "       Search Security, System, RDP, Tasks, PowerShell logs by keyword" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  CLICKFIX / DRIVE-BY TRIAGE" -ForegroundColor Yellow
    Write-Host "  ---------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  [6]  Recently Written Files Hunt" -ForegroundColor White
    Write-Host "       Detect files dropped during ClickFix or drive-by attacks" -ForegroundColor DarkGray
    Write-Host "  [7]  RunMRU Execution Hunt" -ForegroundColor White
    Write-Host "       Run dialog history across all user profiles" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  FORENSICS  |  Investigation Numerique" -ForegroundColor Yellow
    Write-Host "  ---------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  [8]  DFIR System Info" -ForegroundColor White
    Write-Host "       OS baseline, network config, local admins, AV posture" -ForegroundColor DarkGray
    Write-Host "  [9]  Browser Forensics" -ForegroundColor White
    Write-Host "       Extensions & notification perms across Chrome, Edge, Brave, Firefox" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  ---------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  [Q]  Quit (returns to shell)" -ForegroundColor Red
    Write-Host "  [D]  Exit and Delete Riposte from this device" -ForegroundColor Red
    Write-Host "  ---------------------------------------------------------------" -ForegroundColor DarkGray
    $choice = Repair-Input (Read-Host " [?] Select an option")
    if ($choice -eq '1') {
        $data = Get-Persistence
        if ($data) {
            Process-RemediationLoop -items $data -title "PERSISTENCE HUNT RESULTS"
        } else {
            Write-Host "[-] No obvious persistence mechanisms found." -ForegroundColor Green
            Pause
        }
    }
    elseif ($choice -eq '2') { Search-GlobalKeyword }
    elseif ($choice -eq '3') { Get-RMMHunt }
    elseif ($choice -eq '4') { Get-PSHistory }
    elseif ($choice -eq '5') { Get-EventLogSearch }
    elseif ($choice -eq '6') { Get-RecentlyWrittenFiles }
    elseif ($choice -eq '7') { Get-RunMRU }
    elseif ($choice -eq '8') { Get-SystemInfo }
    elseif ($choice -eq '9') { Get-BrowserForensics }
    elseif ($choice -eq 'Q' -or $choice -eq 'q') { return $true }
    elseif ($choice -eq 'D' -or $choice -eq 'd') { return 'destruct' }
    else {
        Write-Host "[-] Invalid selection." -ForegroundColor Red
        Start-Sleep -Seconds 1
    }
}

# Main Loop
while ($true) {
    $quit = Show-Menu
    if ($quit -eq $true) {
        Write-Host "[+] Riposte exited. Session preservee." -ForegroundColor Green
        break
    }
    if ($quit -eq 'destruct') {
        $scriptPath  = $MyInvocation.MyCommand.Path
        if (-not $scriptPath) { $scriptPath = $PSCommandPath }
        if (-not $scriptPath) {
            Write-Host "[-] Cannot determine script path. Deletion not possible in this shell context." -ForegroundColor Red
            Write-Host "[+] Shell session preserved." -ForegroundColor Green
            break
        }
        $parentDir   = Split-Path $scriptPath -Parent
        $parentName  = Split-Path $parentDir -Leaf

        Write-Host ""
        Write-Host "  [!] EXIT AND DELETE" -ForegroundColor Red
        Write-Host "  Script : $scriptPath" -ForegroundColor DarkGray
        if ($parentName -eq 'Riposte') {
            Write-Host "  Folder : $parentDir (will be deleted)" -ForegroundColor DarkGray
        } else {
            Write-Host "  Folder : $parentDir (will NOT be deleted - not named 'Riposte')" -ForegroundColor DarkGray
        }
        Write-Host ""
        Write-Host "  Press Q to return to shell without deleting." -ForegroundColor Red
        $confirm = Read-Host "  [?] Type YES to confirm deletion or Q to cancel"

        if ($confirm -eq 'Q' -or $confirm -eq 'q') {
            Write-Host "[+] Cancelled. Returning to shell." -ForegroundColor Green
            break
        }

        if ($confirm -ne 'YES') {
            Write-Host "[-] Invalid confirmation. Type YES exactly. Returning to shell." -ForegroundColor Red
            break
        }

        if ($parentName -eq 'Riposte') {
            # Move off the folder and release any handles before scheduling deletion
            $driveRoot = Split-Path -Qualifier $parentDir
            Set-Location "$driveRoot\" -ErrorAction SilentlyContinue
            # Force garbage collection to release file handles
            [GC]::Collect()
            [GC]::WaitForPendingFinalizers()
            [GC]::Collect()
            try {
                # Schedule: delete folder first, only kill parent PS if folder persists after long delay
                $rdCmd = "timeout /t 2 /nobreak >nul & rd /s /q `"$parentDir`" & if exist `"$parentDir`" (timeout /t 5 /nobreak >nul & rd /s /q `"$parentDir`")"
                Start-Process -FilePath "cmd.exe" -ArgumentList "/c $rdCmd" -WindowStyle Hidden
                Write-Host "[+] Riposte folder queued for deletion: $parentDir" -ForegroundColor Green
                Write-Host "    (Deletion completes ~2 seconds after shell returns)" -ForegroundColor DarkGray
            } catch {
                Write-Host "[-] Failed to queue folder deletion: $_" -ForegroundColor Red
            }
        } else {
            # Delete file only
            try {
                Remove-Item -Path $scriptPath -Force -ErrorAction Stop
                Write-Host "[+] Riposte.ps1 deleted: $scriptPath" -ForegroundColor Green
            } catch {
                Write-Host "[-] Failed to delete file: $_" -ForegroundColor Red
            }
        }
        Write-Host "[+] Shell session preserved." -ForegroundColor Green
        break
    }
}
