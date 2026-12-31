#Requires -Version 4.0
# Audit who or what is resetting a domain account password. Run on the domain controller that logged event 4724.
# Read-only. Changes nothing. Never prints passwords or password-related command lines.
param([string]$Account = 'admin', [int]$Days = 14)
$ErrorActionPreference = 'Stop'
$since = (Get-Date).AddDays(-$Days)
$words = 'net1?(\.exe)?\s+user\s|Set-ADAccountPassword|SetPassword|Set-LocalUser|dsmod\s+user|pspasswd|unicodePwd|Reset-ComputerMachinePassword|AdmPwd'
function Protect([string]$t) {
    if (-not $t) { return '' }
    $t = $t -replace '\s+', ' '
    if ($t -match ($words + '|pass|pwd|secret|token|apikey| /p[: ]| -p ')) { return '[hidden: mentions a password or account command]' }
    if ($t.Length -gt 200) { $t = $t.Substring(0, 200) }
    return $t
}
function Get-Data($e) {
    $x = [xml]$e.ToXml(); $d = @{}
    foreach ($i in $x.Event.EventData.Data) { if ($i.Name) { $d[$i.Name] = $i.'#text' } }
    return $d
}
function Read-Events($filter, $max) {
    try { return @(Get-WinEvent -FilterHashtable $filter -MaxEvents $max) }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { Write-Output ('  not read ' + $filter.LogName + ': ' + $_.Exception.Message) | Out-Host }
        return @()
    }
}
function Section($name, $block) {
    Write-Output ('=== ' + $name)
    try { Invoke-Command -ScriptBlock $block } catch { Write-Output ('  section failed: ' + $_.Exception.Message) }
}

Write-Output ('Computer: ' + $env:COMPUTERNAME + '  Local time: ' + (Get-Date).ToString('s') + '  Account: ' + $Account)
$resets = @()

Section '1. Account' {
    Import-Module ActiveDirectory
    $u = Get-ADUser -Identity $Account -Properties PasswordLastSet, whenCreated, whenChanged, LastLogonDate, PasswordNeverExpires, Description, MemberOf, SID
    Write-Output ('  DN: ' + $u.DistinguishedName)
    Write-Output ('  SID: ' + $u.SID.Value + ' Enabled=' + $u.Enabled + ' Created=' + $u.whenCreated.ToString('s') + ' Changed=' + $u.whenChanged.ToString('s'))
    Write-Output ('  PasswordLastSet=' + $u.PasswordLastSet + ' NeverExpires=' + $u.PasswordNeverExpires + ' LastLogon=' + $u.LastLogonDate)
    Write-Output ('  Description: ' + (Protect $u.Description))
    Write-Output ('  Member of: ' + (@($u.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=', '' }) -join '; '))
    Write-Output '  Replication history (Version is the number of times the value has changed):'
    Get-ADReplicationAttributeMetadata -Object $u.DistinguishedName -Server $env:COMPUTERNAME | Where-Object { $_.AttributeName -match 'pwdLastSet|unicodePwd|userAccountControl|member' } | ForEach-Object {
        Write-Output ('    ' + $_.AttributeName + ' Version=' + $_.Version + ' LastChange=' + $_.LastOriginatingChangeTime.ToString('s') + ' From=' + (($_.LastOriginatingChangeDirectoryServerIdentity -split ',')[1] -replace '^CN=', ''))
    }
}

Write-Output '=== 2. Reset and change events for the account'
try { Write-Output ('  Security log starts: ' + (Get-WinEvent -LogName Security -MaxEvents 1 -Oldest).TimeCreated.ToString('s')) } catch { }
foreach ($e in (Read-Events @{ LogName = 'Security'; Id = 4723, 4724, 4738, 4740, 4767; StartTime = $since } 2000)) {
    $d = Get-Data $e
    if ($d['TargetUserName'] -ne $Account) { continue }
    if ($e.Id -eq 4724) { $resets += $e.TimeCreated }
    $extra = ''
    if ($e.Id -eq 4738) { $extra = ' PasswordLastSet=' + $d['PasswordLastSet'] + ' UAC=' + $d['OldUacValue'] + '/' + $d['NewUacValue'] }
    Write-Output ('  ' + $e.TimeCreated.ToString('s') + ' id=' + $e.Id + ' by=' + $d['SubjectDomainName'] + '\' + $d['SubjectUserName'] + ' logonid=' + $d['SubjectLogonId'] + $extra)
}
Write-Output ('  Resets found: ' + $resets.Count)

Section '3. Who signs in with the account, and from where' {
    $rows = foreach ($e in (Read-Events @{ LogName = 'Security'; Id = 4624, 4625, 4768, 4771, 4776; StartTime = $since } 60000)) {
        $d = Get-Data $e
        if (($d['TargetUserName'] -replace '@.*', '') -ne $Account) { continue }
        New-Object psobject -Property @{ Time = $e.TimeCreated; Key = ('id=' + $e.Id + ' type=' + $d['LogonType'] + ' from=' + $d['IpAddress'] + ' ' + $d['WorkstationName'] + $d['Workstation'] + ' status=' + $d['Status'] + ' process=' + $d['ProcessName']) }
    }
    $g = @($rows | Group-Object Key | Sort-Object Count -Descending)
    Write-Output ('  Distinct combinations: ' + $g.Count)
    $g | Select-Object -First 30 | ForEach-Object {
        $t = @($_.Group | ForEach-Object { $_.Time } | Sort-Object)
        Write-Output ('  x' + $_.Count + ' ' + $t[0].ToString('s') + ' to ' + $t[-1].ToString('s') + ' ' + $_.Name)
    }
}

Section '4. Activity within 60 seconds of each reset' {
    foreach ($r in @($resets | Select-Object -First 4)) {
        Write-Output ('  --- reset at ' + $r.ToString('s'))
        $window = @{ StartTime = $r.AddSeconds(-60); EndTime = $r.AddSeconds(15) }
        foreach ($log in 'Application', 'System', 'Security', 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-GroupPolicy/Operational', 'Microsoft-Windows-Sysmon/Operational') {
            if (-not (Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue)) { continue }
            $f = @{ LogName = $log; StartTime = $window.StartTime; EndTime = $window.EndTime }
            if ($log -eq 'Security') { $f.Id = 4688, 4648, 4672, 4697, 4698, 4702 }
            $ev = @(Read-Events $f 200)
            if ($log -eq 'Security') {
                $ev | Select-Object -First 25 | ForEach-Object { $d = Get-Data $_; Write-Output ('    ' + $_.TimeCreated.ToString('HH:mm:ss') + ' Security ' + $_.Id + ' user=' + $d['SubjectUserName'] + ' target=' + $d['TargetUserName'] + ' process=' + $d['NewProcessName'] + $d['ProcessName'] + ' parent=' + $d['ParentProcessName'] + ' task=' + $d['TaskName'] + ' cmd=' + (Protect $d['CommandLine'])) }
            } else {
                $ev | Group-Object ProviderName, Id | Select-Object -First 15 | ForEach-Object { Write-Output ('    ' + $_.Group[0].TimeCreated.ToString('HH:mm:ss') + ' ' + $log + ' x' + $_.Count + ' ' + $_.Name + ' ' + (Protect $_.Group[0].Message)) }
            }
        }
    }
    auditpol.exe /get /subcategory:'Process Creation' | Where-Object { $_ -match 'Process Creation' } | ForEach-Object { Write-Output ('  Audit setting: ' + $_.Trim()) }
}

Section '5. Scheduled tasks that ran near a reset or touch passwords' {
    foreach ($t in Get-ScheduledTask) {
        $i = $null
        try { $i = Get-ScheduledTaskInfo -InputObject $t } catch { }
        $cmd = @($t.Actions | ForEach-Object { '' + $_.Execute + ' ' + $_.Arguments }) -join ' ; '
        $near = $false
        if ($i -and $i.LastRunTime) { foreach ($r in $resets) { if ([math]::Abs(($i.LastRunTime - $r).TotalSeconds) -le 120) { $near = $true } } }
        if ($near -or $cmd -match ($words + '|password')) {
            $exe = @($t.Actions | ForEach-Object { $_.Execute }) -join ' ; '
            Write-Output ('  ' + $t.TaskPath + $t.TaskName + ' runs-as=' + $t.Principal.UserId + ' state=' + $t.State + ' last=' + $i.LastRunTime + ' near-reset=' + $near + ' exe=' + $exe + ' args=' + (Protect (@($t.Actions | ForEach-Object { $_.Arguments }) -join ' ; ')))
        }
    }
}

Section '6. LAPS and password tooling' {
    foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd', 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS') {
        if (Test-Path $k) {
            $p = Get-ItemProperty $k
            Write-Output ('  ' + $k + ': ' + (@($p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $_.Name + '=' + $_.Value }) -join ' '))
        }
    }
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions' | ForEach-Object {
        $p = Get-ItemProperty $_.PSPath
        if ($p.DllName -match 'AdmPwd|laps') { Write-Output ('  Group Policy extension present: ' + $p.DllName) }
    }
    Get-WmiObject Win32_Service | Where-Object { $_.PathName -match 'passwordstate|passportal|cyberark|laps|admpwd|quickpass|cyberqp|techidmanager|evo' -or $_.StartName -match ('(^|\\)' + $Account + '(@|$)') } | ForEach-Object { Write-Output ('  Service ' + $_.Name + ' runs-as=' + $_.StartName + ' state=' + $_.State + ' ' + (Protect $_.PathName)) }
}

Section '7. Scripts that contain password commands (file names only)' {
    $places = @((Join-Path $env:ProgramData 'CentraStage'), 'C:\Scripts', (Join-Path $env:SystemRoot 'SYSVOL\sysvol'), (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu'), (Join-Path $env:SystemRoot 'Temp'))
    $files = @(foreach ($p in $places) { if (Test-Path $p) { Get-ChildItem $p -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(ps1|psm1|bat|cmd|vbs|xml|ini)$' -and $_.Length -le 2MB } } })
    $hits = @($files | Select-String -Pattern $words -ErrorAction SilentlyContinue | Group-Object Path)
    Write-Output ('  Files checked: ' + $files.Count + '  with matches: ' + $hits.Count)
    $hits | Select-Object -First 30 | ForEach-Object {
        $f = Get-Item $_.Name
        $what = @($_.Group | ForEach-Object { ($_.Matches[0].Value -split '\s+')[0] } | Sort-Object -Unique) -join ','
        Write-Output ('  ' + $f.LastWriteTime.ToString('s') + ' [' + $what + '] ' + $f.FullName)
    }
}
Write-Output 'RESULT: COMPLETE'
exit 0
# SIG # Begin signature block
# MIIfLwYJKoZIhvcNAQcCoIIfIDCCHxwCAQMxDTALBglghkgBZQMEAgEwewYKKwYB
# BAGCNwIBBKBtBGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCD+nKyfdt7r4Xdf
# luz5IwEwGt1EYhkjd4S2Bn+8M8AK3qCCBIQwggSAMIIC6KADAgECAhAS3SKuPo1H
# 6Lry0l2vfrkUMA0GCSqGSIb3DQEBCwUAMEIxIDAeBgNVBAoTF1Jpc29sdiBJVCBT
# b2x1dGlvbnMgTHRkMR4wHAYDVQQDExVSaXNvbHYgU2NyaXB0IFNpZ25pbmcwHhcN
# MjYxMjI5MTkyMjExWhcNMjkxMjI5MTkzMjExWjBCMSAwHgYDVQQKExdSaXNvbHYg
# SVQgU29sdXRpb25zIEx0ZDEeMBwGA1UEAxMVUmlzb2x2IFNjcmlwdCBTaWduaW5n
# MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAsj3h4RmPU0Y1h0r2Q8fB
# f6Oqsdlg62c6cUnNwsa07z4Ph//CSzhhr78YRB8JwZ1eH/xkVlHF8XFffYBC/K8O
# rnYMzO+Ogyf/9LbmZR8MdloA/DCb4k2kOkLO2Ha1X4qbfwkP5VRAlubgHClpDtNs
# HohHiN46DREzVsr3ggHtj6Z/A/NqwKBT2jtgjELSzCvh8Lzhruwoz4mZktRVQ5zQ
# rx1Dw+l0ytYxBjaEMbKxXNes/e7PwCwyUrCKWVBsjQgMY/w4TY1JPebXW6x2ZPzB
# FYYLhyfEHQWQ+GD5dlxbhtCHPpGcwAivYxVYWo34hCUhka1Zq19duZVaMZywa4nq
# QTOk7yt16qN1eknC+yhp4RJsk3JJp5Akw48D0j7jXVWLtWuhaRINvMyKt+4mVfI/
# 2DwHHQ60nF0byGeJgZu5ZgHu0Lvq+qtc8BcCo96KQmCzIae/3qhJZOjbD9wXDLb1
# N2y161JLnrEPgFT1C9nLuyW1/IwXdOVjR1F5rzMPK3/xAgMBAAGjcjBwMA4GA1Ud
# DwEB/wQEAwIHgDAJBgNVHRMEAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMDMB8GA1Ud
# IwQYMBaAFCg5iyvb6ZCwofSd3AfseC84rsMtMB0GA1UdDgQWBBQoOYsr2+mQsKH0
# ndwH7HgvOK7DLTANBgkqhkiG9w0BAQsFAAOCAYEAGzygpIUl80dUEOkvzWySBjBO
# GaGY7oGPoTf9J2PvkfMw2MSbvLZ6EM8HmF12xaK+6BGyei2lHr8mgwUIm8o+9XKR
# qewUfBw1Prg/Hx0k8aqrr2T3LKy48MKd2wSqhgGREe3DJ1SFn8vtCFAKQWMxjhKc
# VRVpLlp6ZbqiDF4Yck7IACNgmO15GJ8+Qo5HC3ZM7/z2XsR0E9HlrWgI7JULcKg2
# ayAjwQY+4UGzWwEoNtDL/stdBdyfsbZaRUImn7MqHPS0X8EnnTn0yoIEdMi6rk+u
# F6cCCHmXM8JYZ0zxTTbmdHnXuD0vzzN1btMwutgAtSdxSCUbYTdS1z6c7gQtLwxO
# 2Lj40uCf9fw9q1ax4FxmWkE2Ypnss2mzf62KDJlkAsdxeRlA/iVUijPt4l5UVJyQ
# M95CCd5ECIuaoTuK4qCOvsDM/8bo3IuQp+ab5tabrmJfZR4TFtfmpFSd1ToQYenZ
# qGMpWLo4R2F6VC6eEaNKlPFLOswRimE5g7avkWljMYIaATCCGf0CAQEwVjBCMSAw
# HgYDVQQKExdSaXNvbHYgSVQgU29sdXRpb25zIEx0ZDEeMBwGA1UEAxMVUmlzb2x2
# IFNjcmlwdCBTaWduaW5nAhAS3SKuPo1H6Lry0l2vfrkUMAsGCWCGSAFlAwQCAaB8
# MBAGCisGAQQBgjcCAQwxAjAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwG
# CisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCN5/9a
# 4Cd1AgWXIQmaby9t+PrDNuHyKSiZcMUf2dV24TALBgkqhkiG9w0BAQEEggGAEU5H
# lXLWRznOG7NNmgV0Jmedz2hWFAYHHXHn6+UJxkr/aTSLKSVSYT6+zK6lJQ3kqpPZ
# se0KhKP1EWI5D+/NXNlRA3ndTWlIfM6mG534hP2XWhv2T+1avpJ/4Z64vVakZQ6y
# 9P08VIR3ciZ+yWnjIh/H4TH9uGKUesAttBT4H9nbTdls7Q5ys7OFYYt4C+X5p7h2
# VxPnuUJR/4Ejax5QFFDTbCCwxKIOriTiy5u3lcIMbdFDLhmDM2f8dF3Mcoi23Jtt
# eOXh3ea/fg6MiQXt/sP84WB1K0mEApmjmzBu0ZvnPE+lwmlyA94PvrYljb1XUIQU
# 0W8zHkuzFNw3FSGr2ydn1CdrQlPJ+ndT8yy8IGvTv8DJWQ0/9xxyQfumtcPBE/6n
# CqYbY6x8J6FLs8PZXH46zuWG+AYNPPu/nuo33S9ecyV0yeBhWisGE90pT7ajuGT/
# sF/tbX2t+Ng6bJ1aglS6rfE0TC0NJ4X4ZmPlHAsImGifBa78cDsMAdYUka7XoYIX
# gjCCF34GCisGAQQBgjcDAwExghduMIIXagYJKoZIhvcNAQcCoIIXWzCCF1cCAQMx
# DzANBglghkgBZQMEAgEFADCBggYLKoZIhvcNAQkQAQSgcwRxMG8CAQEGCWCGSAGG
# /WwHATAxMA0GCWCGSAFlAwQCAQUABCCpDn0dVjq9Ud4b6uh18Iu6PP1r/BedwUhj
# uFx8Lg2W4AIQMFUWMgOgRsm/wOifiRzAlRgPMjAyNjEyMzExNDI1MDJaAgkAwwzK
# u6akrsegghM6MIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG
# 9w0BAQwFADBlMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkw
# FwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSQwIgYDVQQDExtEaWdpQ2VydCBBc3N1
# cmVkIElEIFJvb3QgQ0EwHhcNMjIwODAxMDAwMDAwWhcNMzExMTA5MjM1OTU5WjBi
# MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
# d3cuZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3Qg
# RzQwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC/5pBzaN675F1KPDAi
# MGkz7MKnJS7JIT3yithZwuEppz1Yq3aaza57G4QNxDAf8xukOBbrVsaXbR2rsnny
# yhHS5F/WBTxSD1Ifxp4VpX6+n6lXFllVcq9ok3DCsrp1mWpzMpTREEQQLt+C8weE
# 5nQ7bXHiLQwb7iDVySAdYyktzuxeTsiT+CFhmzTrBcZe7FsavOvJz82sNEBfsXpm
# 7nfISKhmV1efVFiODCu3T6cw2Vbuyntd463JT17lNecxy9qTXtyOj4DatpGYQJB5
# w3jHtrHEtWoYOAMQjdjUN6QuBX2I9YI+EJFwq1WCQTLX2wRzKm6RAXwhTNS8rhsD
# dV14Ztk6MUSaM0C/CNdaSaTC5qmgZ92kJ7yhTzm1EVgX9yRcRo9k98FpiHaYdj1Z
# XUJ2h4mXaXpI8OCiEhtmmnTK3kse5w5jrubU75KSOp493ADkRSWJtppEGSt+wJS0
# 0mFt6zPZxd9LBADMfRyVw4/3IbKyEbe7f/LVjHAsQWCqsWMYRJUadmJ+9oCw++hk
# pjPRiQfhvbfmQ6QYuKZ3AeEPlAwhHbJUKSWJbOUOUlFHdL4mrLZBdd56rF+NP8m8
# 00ERElvlEFDrMcXKchYiCd98THU/Y+whX8QgUWtvsauGi0/C1kVfnSD8oR7FwI+i
# sX4KJpn15GkvmB0t9dmpsh3lGwIDAQABo4IBOjCCATYwDwYDVR0TAQH/BAUwAwEB
# /zAdBgNVHQ4EFgQU7NfjgtJxXWRM3y5nP+e6mK4cD08wHwYDVR0jBBgwFoAUReui
# r/SSy4IxLVGLp6chnfNtyA8wDgYDVR0PAQH/BAQDAgGGMHkGCCsGAQUFBwEBBG0w
# azAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEMGCCsGAQUF
# BzAChjdodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRBc3N1cmVk
# SURSb290Q0EuY3J0MEUGA1UdHwQ+MDwwOqA4oDaGNGh0dHA6Ly9jcmwzLmRpZ2lj
# ZXJ0LmNvbS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcmwwEQYDVR0gBAowCDAG
# BgRVHSAAMA0GCSqGSIb3DQEBDAUAA4IBAQBwoL9DXFXnOF+go3QbPbYW1/e/Vwe9
# mqyhhyzshV6pGrsi+IcaaVQi7aSId229GhT0E0p6Ly23OO/0/4C5+KH38nLeJLxS
# A8hO0Cre+i1Wz/n096wwepqLsl7Uz9FDRJtDIeuWcqFItJnLnU+nBgMTdydE1Od/
# 6Fmo8L8vC6bp8jQ87PcDx4eo0kxAGTVGamlUsLihVo7spNU96LHc/RzY9HdaXFSM
# b++hUD38dglohJ9vytsgjTVgHAIDyyCwrFigDkBjxZgiwbJZ9VVrzyerbHbObyMt
# 9H5xaiNrIv8SuFQtJ37YOtnwtoeW/VvRXKwYw02fc7cBqZ9Xql4o4rmUMIIGtDCC
# BJygAwIBAgIQDcesVwX/IZkuQEMiDDpJhjANBgkqhkiG9w0BAQsFADBiMQswCQYD
# VQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGln
# aWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQwHhcN
# MjUwNTA3MDAwMDAwWhcNMzgwMTE0MjM1OTU5WjBpMQswCQYDVQQGEwJVUzEXMBUG
# A1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQg
# RzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMIICIjANBgkq
# hkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtHgx0wqYQXK+PEbAHKx126NGaHS0URed
# Ta2NDZS1mZaDLFTtQ2oRjzUXMmxCqvkbsDpz4aH+qbxeLho8I6jY3xL1IusLopuW
# 2qftJYJaDNs1+JH7Z+QdSKWM06qchUP+AbdJgMQB3h2DZ0Mal5kYp77jYMVQXSZH
# ++0trj6Ao+xh/AS7sQRuQL37QXbDhAktVJMQbzIBHYJBYgzWIjk8eDrYhXDEpKk7
# RdoX0M980EpLtlrNyHw0Xm+nt5pnYJU3Gmq6bNMI1I7Gb5IBZK4ivbVCiZv7PNBY
# qHEpNVWC2ZQ8BbfnFRQVESYOszFI2Wv82wnJRfN20VRS3hpLgIR4hjzL0hpoYGk8
# 1coWJ+KdPvMvaB0WkE/2qHxJ0ucS638ZxqU14lDnki7CcoKCz6eum5A19WZQHkqU
# JfdkDjHkccpL6uoG8pbF0LJAQQZxst7VvwDDjAmSFTUms+wV/FbWBqi7fTJnjq3h
# j0XbQcd8hjj/q8d6ylgxCZSKi17yVp2NL+cnT6Toy+rN+nM8M7LnLqCrO2JP3oW/
# /1sfuZDKiDEb1AQ8es9Xr/u6bDTnYCTKIsDq1BtmXUqEG1NqzJKS4kOmxkYp2WyO
# Di7vQTCBZtVFJfVZ3j7OgWmnhFr4yUozZtqgPrHRVHhGNKlYzyjlroPxul+bgIsp
# zOwbtmsgY1MCAwEAAaOCAV0wggFZMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0O
# BBYEFO9vU0rp5AZ8esrikFb2L9RJ7MtOMB8GA1UdIwQYMBaAFOzX44LScV1kTN8u
# Zz/nupiuHA9PMA4GA1UdDwEB/wQEAwIBhjATBgNVHSUEDDAKBggrBgEFBQcDCDB3
# BggrBgEFBQcBAQRrMGkwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0
# LmNvbTBBBggrBgEFBQcwAoY1aHR0cDovL2NhY2VydHMuZGlnaWNlcnQuY29tL0Rp
# Z2lDZXJ0VHJ1c3RlZFJvb3RHNC5jcnQwQwYDVR0fBDwwOjA4oDagNIYyaHR0cDov
# L2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZFJvb3RHNC5jcmwwIAYD
# VR0gBBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4IC
# AQAXzvsWgBz+Bz0RdnEwvb4LyLU0pn/N0IfFiBowf0/Dm1wGc/Do7oVMY2mhXZXj
# DNJQa8j00DNqhCT3t+s8G0iP5kvN2n7Jd2E4/iEIUBO41P5F448rSYJ59Ib61eoa
# lhnd6ywFLerycvZTAz40y8S4F3/a+Z1jEMK/DMm/axFSgoR8n6c3nuZB9BfBwAQY
# K9FHaoq2e26MHvVY9gCDA/JYsq7pGdogP8HRtrYfctSLANEBfHU16r3J05qX3kId
# +ZOczgj5kjatVB+NdADVZKON/gnZruMvNYY2o1f4MXRJDMdTSlOLh0HCn2cQLwQC
# qjFbqrXuvTPSegOOzr4EWj7PtspIHBldNE2K9i697cvaiIo2p61Ed2p8xMJb82Yo
# sn0z4y25xUbI7GIN/TpVfHIqQ6Ku/qjTY6hc3hsXMrS+U0yy+GWqAXam4ToWd2UQ
# 1KYT70kZjE4YtL8Pbzg0c1ugMZyZZd/BdHLiRu7hAWE6bTEm4XYRkA6Tl4KSFLFk
# 43esaUeqGkH/wyW4N7OigizwJWeukcyIPbAvjSabnf7+Pu0VrFgoiovRDiyx3zEd
# mcif/sYQsfch28bZeUz2rtY/9TCA6TD8dC3JE3rYkrhLULy7Dc90G6e8BlqmyIjl
# gp2+VqsS9/wQD7yFylIz0scmbKvFoW2jNrbM1pD2T7m3XDCCBu0wggTVoAMCAQIC
# EAhP3DNPfkVO28MPj/mSGDUwDQYJKoZIhvcNAQELBQAwaTELMAkGA1UEBhMCVVMx
# FzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVz
# dGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMTAeFw0y
# NjA4MDUwMDAwMDBaFw0zNzExMDQyMzU5NTlaMGMxCzAJBgNVBAYTAlVTMRcwFQYD
# VQQKEw5EaWdpQ2VydCwgSW5jLjE7MDkGA1UEAxMyRGlnaUNlcnQgU0hBMjU2IFJT
# QTQwOTYgVGltZXN0YW1wIFJlc3BvbmRlciAyMDI2IDEwggIiMA0GCSqGSIb3DQEB
# AQUAA4ICDwAwggIKAoICAQC2e6byyf7NSvjUm0xls/04xjD4fAkOkbnGQi7+Wpx8
# 1iYxfzViaxSIctuH3KSl5YEYpMuFgGsA31N2D9ATMbfZdw5uaAhuWevQKhDdZIB4
# NnqcfpfpWQXJiQnDdAElETC+bhSEvNLGbA8DtwUpFMQ4yyYQSPqomT92osQAv6hB
# i47ATZS6JfVWe6XxhF4jJZ3iSAuf2Cros1czRSmWRHqMv9AfGZvp8ygYElhudpQj
# tcPpwoOl6QrZJUyV3iINvN4cO05prGV0fkjG426xDr2d3z9lcSIHkdvGPdGUrXdx
# fVbgOUVcp2/8ISEzwKPW++Wa+E2ujI91EZtukGWDJ/xZ27k3oHKEXBRGfRTqjOU+
# jE3ba/5++JSE/7oNHnjs5mekExYN96LV/mxUbCKJb8pBNY4r3uD7hEmk/M81XhVg
# wDA7aMzYC3LZBg9WY5BMmbSay5ecmtJuXaB/0nKWmQmVZeqTVDgsmzHP5MQuhAJk
# iWNuC9MmCg9TZHXbJ2/yLVSov9p16UDTLtT0+aa1vN71fHeu1qMLlLNB3WOB/ADC
# xr3S/1hxI92Z6jKgEED/btwIvbfuXkNNhg8MtDg43c4tMZae9FvqMOt/9PvmAxF9
# TNIsIFB8G6yb36ZJZGUL8N/pL971DyLXcK6HM5PYnH5X+eVtczhCgHCVQCF6XDAl
# PQIDAQABo4IBlTCCAZEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUFMljijAu1Er7
# bpTz5uNAfvXszeIwHwYDVR0jBBgwFoAU729TSunkBnx6yuKQVvYv1Ensy04wDgYD
# VR0PAQH/BAQDAgeAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMIGVBggrBgEFBQcB
# AQSBiDCBhTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMF0G
# CCsGAQUFBzAChlFodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRU
# cnVzdGVkRzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcnQwXwYD
# VR0fBFgwVjBUoFKgUIZOaHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0
# VHJ1c3RlZEc0VGltZVN0YW1waW5nUlNBNDA5NlNIQTI1NjIwMjVDQTEuY3JsMCAG
# A1UdIAQZMBcwCAYGZ4EMAQQCMAsGCWCGSAGG/WwHATANBgkqhkiG9w0BAQsFAAOC
# AgEAjcU6YR6dUgrfmawJgH59KECxa9Ji8sEi2g10CBDaMiqsaxWyW5cwlT/6ZF5s
# FznazqVsoC85U9dqLOYqQwst+UQQoNlDHgKRLa3xoc+OReFreFhnTXSG0Vrd2E2C
# ZqUfm+5a+He1MJ/h+tNLuA+0Zzhn/Fo+FDYAHWZHx4R79ZsfRFYe9UiXpXBDf6Dk
# Uo183Y38NYmR/XfDYf7YZ+oR9t3flbDwK+hgGMs0gNNp1w9Z2CyOyI5or/sSwomA
# uNQ0hWC9xoU4stD8aWsD7RkcmgVRs6vlIk3zPKQ+ylcheWkMlj+CoVRlFE55pv0Z
# WCaFt04lwP/rdGHE9qEVQZtyRE42ox7oNgC/r+Y4bSlZ3dw9K2x1xLtu6PkPKeLB
# FjzKigwfqm3Hm+k/+lnME8F5kPZTgiy2HLEHklpryqs6QHnPXrRNeIzkAMyylnRN
# 8P0wmirS0WkU+ywpEWFZ4QNg+9xS43tTuW9x0eXh7NDc1P/sV+zWxHXKH8tFt1nc
# HdVzqrZaYPyYMLSn2TOXajveJW1L3joiQSPsWRGxkbDDW15jERFE4LvjnGu2O9zD
# 1nLJSMdlYZEikl4w2w+q4IN/R+TIe0H4ngCI1moJCTbevGH4punIxM1Uoi0nmX3Z
# K+XbRT01uowE5ViXWHng0RgsmrX/EdYUo80r3TfMlkD0/YMxggN8MIIDeAIBATB9
# MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UE
# AxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEy
# NTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUwDQYJYIZIAWUDBAIBBQCggdEw
# GgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNjEy
# MzExNDI1MDJaMCsGCyqGSIb3DQEJEAIMMRwwGjAYMBYEFFHZq9oDSXPYT0JmrKSC
# SOazacQ5MC8GCSqGSIb3DQEJBDEiBCCSjgOC+4iXYclmwSEVMcManpwpAS7P2A7d
# Wi383dCz8jA3BgsqhkiG9w0BCRACLzEoMCYwJDAiBCAtoJ2n9BMfn+cttsXm6cll
# Z1WvBD8ep0LMDSEg4UHr/DANBgkqhkiG9w0BAQEFAASCAgC1K8Q7+SIuYdcOcWXy
# BH990luIMIfh6viawvbwCj7Yq/z+n9mqYZ1QCJ2BYhzZKzDdM8CvtAzOkqrUaOrU
# PjOydheZXDBjQWFWnTbvLE348EuV+ulWgIH4ltA4/2wr06WSu1JFtGBsMUihzAhd
# 6l5+wDRU2Zth2l70h5MCDft5SnrwBwnclaoYHHL6wywrfa/sBD9ijNU7t8uQ+PfI
# cmBB7bf2fE9Qdii+jE/Ojjn3Jqy3mmkNjOIAhb6/7mOt/yAhv4tyU4yz/RzaBEM2
# GPb+F5atm5D/fBgHMsQyvBOfzy5JAAwBgHOsEx2oPrwRzgGOt8252mrtez5wqB79
# 84IB6u3IqKhyzUAv5KYaz+6VLsfeCYeIgPt3zUBH0uXUZ4hB0agGMkh1u9adrnes
# pyPFvGzEcPy/oCP0vA43G0Tgfv0yo6YXrJsNsMlO1EcO2AF6rUyeJcgRi57r6elW
# nefxAzt5QW3ivt8mAaulZOMtmQjrN4ogriwjgU+s1uJ7SyjF2jD0V9Md8BNn28o0
# tZzKHBG0B0scVpW1Cq/fmvau1XkF26Gy/b0sxdp/R+nx4OCx9n2q5OTCSUTd/AiR
# KwLpRCPkIxZkGVH4QTInV1IEbLISqQw9iW+e8SBTuQS7QxgHTlMbU2+ZezHEOWae
# mkHL9nTX35c9+TcLl2b3m9xuxg==
# SIG # End signature block
