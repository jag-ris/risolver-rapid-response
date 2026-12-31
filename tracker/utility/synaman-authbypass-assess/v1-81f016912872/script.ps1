#Requires -Version 4.0
# SynaMan unauthenticated config access, vendor advisory 2026-12-31. Fixed in build 1677.
# Read-only assessment. Changes nothing. Never calls the vulnerable operation. Prints no config or key content.
$ErrorActionPreference = 'Stop'
$fixedBuild = 1677
$issues = @()
$indicators = @()

try {
    $services = @(Get-WmiObject Win32_Service | Where-Object { $_.Name -match 'synaman' -or $_.DisplayName -match 'synaman' -or $_.PathName -match 'synaman' })
    $allProcs = @(Get-WmiObject Win32_Process)
} catch {
    Write-Output 'RESULT: NOT-CONFIRMED service or process enumeration failed'
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
$procs = @($allProcs | Where-Object { $_.ExecutablePath -match 'synaman' -or $_.CommandLine -match 'synaman' })
$pids = @($services | ForEach-Object { $_.ProcessId }) + @($procs | ForEach-Object { $_.ProcessId })
$pids = @($pids | Where-Object { $_ -gt 0 } | Sort-Object -Unique)

# Install folder: a parent of a service or process path that holds config\AppConfig.xml
$paths = @()
foreach ($s in $services) { if ($s.PathName -match '^"?([A-Za-z]:\\[^"]+?\.exe)') { $paths += $Matches[1] } }
$paths += @($procs | ForEach-Object { $_.ExecutablePath })
$paths += 'C:\SynaMan\x', 'D:\SynaMan\x', (Join-Path $env:ProgramFiles 'SynaMan\x')
$roots = @()
foreach ($p in $paths) {
    if (-not $p) { continue }
    $dir = Split-Path $p -Parent
    while ($dir) {
        if (Test-Path (Join-Path $dir 'config\AppConfig.xml')) { $roots += $dir; break }
        $dir = Split-Path $dir -Parent
    }
}
$roots = @($roots | Sort-Object -Unique)
if ($roots.Count -eq 0) {
    if ($services.Count -eq 0 -and $procs.Count -eq 0) {
        Write-Output 'RESULT: SYNAMAN-NOT-FOUND'
        exit 0
    }
    Write-Output 'RESULT: NOT-CONFIRMED SynaMan present but install folder not located'
    $services | ForEach-Object { Write-Output ('Service: ' + $_.Name + ' ' + $_.State) }
    exit 0
}

Write-Output ('Computer: ' + $env:COMPUTERNAME + '  UTC: ' + [DateTime]::UtcNow.ToString('s'))
$services | ForEach-Object { Write-Output ('Service: ' + $_.Name + ' State=' + $_.State + ' StartMode=' + $_.StartMode + ' RunAs=' + $_.StartName) }

$listen = @()
try { $listen = @(Get-NetTCPConnection -State Listen | Where-Object { $pids -contains $_.OwningProcess }) }
catch { $issues += 'listener enumeration failed' }
$ports = @($listen | ForEach-Object { $_.LocalPort } | Sort-Object -Unique)
Write-Output ('Listening ports: ' + ($ports -join ', '))

# Command shells started by SynaMan are a strong sign of a web shell
$shells = @($allProcs | Where-Object { $pids -contains $_.ParentProcessId -and $_.Name -match '^(cmd|powershell|pwsh|wscript|cscript|whoami|net|net1|certutil|bitsadmin)\.exe$' })
foreach ($c in $shells) { $indicators += ('SynaMan child process ' + $c.Name + ' PID ' + $c.ProcessId) }

$builds = @()
foreach ($root in $roots) {
    Write-Output ('--- Install folder: ' + $root)
    $cfg = Join-Path $root 'config'
    foreach ($n in 'AppConfig.xml', 'umap.dat', 'reset-token.key', 'WorkerMappings.xml') {
        $f = Join-Path $cfg $n
        if (Test-Path $f) { Write-Output ('Config ' + $n + ' modified ' + (Get-Item $f).LastWriteTime.ToString('s')) }
        else { Write-Output ('Config ' + $n + ' not present') }
    }

    $arch = Join-Path $cfg 'archive'
    if (Test-Path $arch) {
        $a = @(Get-ChildItem $arch -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match 'AppConfig|umap|reset-token|WorkerMappings' } | Sort-Object LastWriteTime -Descending)
        Write-Output ('Archive copies: ' + $a.Count + ' (newest 40 listed)')
        $a | Select-Object -First 40 | ForEach-Object { Write-Output ('  ' + $_.LastWriteTime.ToString('s') + '  ' + $_.FullName.Substring($arch.Length + 1)) }
    } else { Write-Output 'Archive folder not present' }

    # Log search for the diagnostic operation
    $logs = @(Get-ChildItem $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(log|txt|out)$' -or $_.Name -match '\.log\.' })
    Write-Output ('Log files searched: ' + $logs.Count)
    if ($logs.Count -eq 0) { $issues += 'no log files found' }
    else {
        $oldest = ($logs | Sort-Object LastWriteTime | Select-Object -First 1).LastWriteTime.ToString('s')
        Write-Output ('Oldest log last write: ' + $oldest)
        try {
            $hits = @($logs | Select-String -Pattern 'operation=psle|\bpsle\b')
            if ($hits.Count -gt 0) {
                $indicators += ('log references to the diagnostic operation: ' + $hits.Count)
                $hits | Select-Object -Last 40 | ForEach-Object {
                    $line = $_.Line -replace '(?i)(token|key|password|pwd|sessionid)=[^\s\x26]+', '$1=[redacted]'
                    if ($line.Length -gt 300) { $line = $line.Substring(0, 300) }
                    Write-Output ('  HIT ' + $_.Filename + ':' + $_.LineNumber + ' ' + $line)
                }
            }
        } catch { $issues += ('log search incomplete: ' + $_.Exception.Message) }
        $b = @($logs | Sort-Object LastWriteTime -Descending | Select-Object -First 10 | Select-String -Pattern 'Build\s*[:#]?\s*(\d{4})\b' -ErrorAction SilentlyContinue)
        foreach ($m in $b) { Write-Output ('Build text in log ' + $m.Filename + ': ' + $m.Matches[0].Value) }
    }

    # Web root: the product ships its own pages, so list by date for review
    $web = Join-Path $root 'htdocs\webapps\ROOT'
    if (Test-Path $web) {
        $jsp = @(Get-ChildItem $web -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.jspx?$' })
        Write-Output ('JSP files in web root: ' + $jsp.Count + ' (newest 15 by write or create time listed)')
        $jsp | Sort-Object { if ($_.CreationTime -gt $_.LastWriteTime) { $_.CreationTime } else { $_.LastWriteTime } } -Descending | Select-Object -First 15 | ForEach-Object {
            $h = 'unreadable'
            try { $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash } catch { }
            Write-Output ('  W=' + $_.LastWriteTime.ToString('s') + ' C=' + $_.CreationTime.ToString('s') + ' ' + $_.FullName.Substring($web.Length + 1) + ' ' + $h)
        }
    } else { $issues += 'web root not found' }

    # Bundled Java, relevant to the earlier vendor Java advisory
    $rel = Join-Path $root 'jre\release'
    if (Test-Path $rel) { Get-Content $rel | Where-Object { $_ -match '^JAVA_(RUNTIME_)?VERSION=' } | ForEach-Object { Write-Output ('Bundled Java ' + $_) } }
}

# Build shown on the local sign-in page, plain HTTP listeners only. TLS checks are never bypassed.
foreach ($port in $ports) {
    try {
        $r = Invoke-WebRequest -Uri ('http://127.0.0.1:' + $port + '/') -UseBasicParsing -TimeoutSec 15
        if ($r.Content -match 'Build\s*[:#]?\s*(\d{4})\b') { $builds += [int]$Matches[1] }
    } catch { }
}
$build = 0
if ($builds.Count -gt 0) { $build = ($builds | Measure-Object -Minimum).Minimum }

foreach ($i in $issues) { Write-Output ('Coverage gap: ' + $i) }
foreach ($i in $indicators) { Write-Output ('INDICATOR: ' + $i) }
if ($build -gt 0) { Write-Output ('Running build: ' + $build) }
else { Write-Output 'Running build: not confirmed. Read it at the bottom of the SynaMan web page.' }
Write-Output 'No indicator found does not prove the server was not accessed.'

if ($indicators.Count -gt 0) { Write-Output 'RESULT: INDICATORS-FOUND treat as incident' }
elseif ($build -eq 0) { Write-Output 'RESULT: REVIEW build not confirmed' }
elseif ($build -lt $fixedBuild) { Write-Output ('RESULT: VULNERABLE build ' + $build) }
else { Write-Output ('RESULT: PATCHED build ' + $build + ' no indicators found') }
exit 0
# SIG # Begin signature block
# MIIfLwYJKoZIhvcNAQcCoIIfIDCCHxwCAQMxDTALBglghkgBZQMEAgEwewYKKwYB
# BAGCNwIBBKBtBGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDJEsZJBymIAaOP
# TDGewadE7lyi4BaB1V/Iv3JLcbJ6AaCCBIQwggSAMIIC6KADAgECAhAS3SKuPo1H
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
# CisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBj3GfN
# wm67lgGte+b+z1ik+43CSfwuOsMhAWLq+0px2TALBgkqhkiG9w0BAQEEggGAGtfF
# AIPoF+i02mlCyvLxorTaJd6tVow8oQHct8C0KFJ0aa9xM+edETMB0fBaIsiSpWBX
# KYL7YVGnPWVwBqDomzaeHFnZv57WI5TqrQH79TUTihLOHQqAlC7Qd9nQkSa0r9Pi
# BWm2OoS/ZZmzs8/rjHOCwBQNhLh1ic52t3KJx9BNGhSDn3rRaZzP1wcqI5Huyv15
# iZuSisgtpDj1CM76mZ75jbc9eiGWOjiqK4AmU/PPMgpbyI0Yk5YgeFGNegvDn8Uj
# eaIJWkuLAtg2SczZvqGXf3pNPh6ccTXhbZEYbVpEQCfuI1HvWY2NRxOXnPu00LKN
# QMuDmnMjtk0MGuQzC7P9zY83qB8ysITm9Fokk216bY1dsa0dBQheK3IiJshXfBC2
# slG99dUT6m13Cy47f0wtjRLCVshuuoSB4gXyJ4cX2r9f/0vkNsjuslsJLOvzoHrg
# J55MJPbg4vKLK7MiP3azI5RGq/L9VcqwyivsN2e5MtEd2Z+HZu3DsKAlPTy7oYIX
# gjCCF34GCisGAQQBgjcDAwExghduMIIXagYJKoZIhvcNAQcCoIIXWzCCF1cCAQMx
# DzANBglghkgBZQMEAgEFADCBggYLKoZIhvcNAQkQAQSgcwRxMG8CAQEGCWCGSAGG
# /WwHATAxMA0GCWCGSAFlAwQCAQUABCDIQ4Zf9NMxWwProKxroSaasJQISSDDvkvh
# W90jmMNUnQIRALrrUDAhAoeFzLiHSehxz6sYDzIwMjYxMjMxMTM1ODA4WgIIBegg
# uD9+hwmgghM6MIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG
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
# MzExMzU4MDhaMCsGCyqGSIb3DQEJEAIMMRwwGjAYMBYEFFHZq9oDSXPYT0JmrKSC
# SOazacQ5MC8GCSqGSIb3DQEJBDEiBCC6VTKrO/TqS1zw2MEYumBqukhr7PTeZGkl
# DKiBC2tfRDA3BgsqhkiG9w0BCRACLzEoMCYwJDAiBCAtoJ2n9BMfn+cttsXm6cll
# Z1WvBD8ep0LMDSEg4UHr/DANBgkqhkiG9w0BAQEFAASCAgBTIXUY1/PVU6VGpWnT
# zjvBVy5bWHX2tln0cO80EzvkaOIpou8BLOxz2u5wMJjF4UOK0V+/0244/wQXJnXp
# pFSH9QTe3zzv5sSEwN77RnVt86ZwB4ii2JagixqHXMcvgJi6xg1eOcWwOEXF/RQG
# YYFtpEdk17+tOsfBP7nj8xYRcywUXoVdBOJWzi3sVuVEN2zrToWbvM/6JVmoONk7
# Ky1M8mHVXrW5otaGFhqXMdz8HVCmK4gNdmGRDwm91W5+nKfb3fr8KNibFz7m4Ftv
# NWThDm7ZIEacXQHnav7noydeYoTFSxYr8SFiAUs/vOGu/DzYce8nuZKrDAMYdg5x
# YPZK5saXwT9f88Koqq7lldMGE2HgVVqzQ/qQiydIRP9uiXK0HyxDk0e61E6GEgYv
# rW0pB3y/91Ny0ocWtpN7hzUcWA6Y+h2R24+wn8o0DC0046c8aVaFDtGAJqOdmUjU
# vSWbkCwybyH5ypfvcOmGM2XYRbnwaGnL2dZXOwLP/7zX18lkaBJa2W91ZpRjmx5e
# Wdyj/MjTe79G+LpK1zziZOvoN0yQnGP5sFVDUwOrsuNxwU134YjVIpXBbeX5wpdF
# kUfNTGEZifIihX8PQipEWMoLMyDk+YtRvL92epG2pV6zsfzX9GmrUELz53bJXfx6
# 6HSgjfqDrg6y9ZiC1ZpXJrmthQ==
# SIG # End signature block
