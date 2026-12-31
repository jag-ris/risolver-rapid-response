#Requires -Version 4.0
# SynaMan compromise check for the vendor advisory of 2026-12-31 (config download, forged password reset).
# Read-only. Changes nothing. Never calls the vulnerable operation. Prints no config or key content.
$ErrorActionPreference = 'Stop'
$since = [datetime]'2026-12-29T00:00:00'
$root = 'C:\SynaMan'
$web = Join-Path $root 'htdocs\webapps\ROOT'
$script:indicators = @()
$script:review = @()
$script:gaps = @()

function Hide-Secret([string]$t) {
    $t = $t -replace '(?i)(token|key|password|passwd|pwd|sessionid|jsessionid|secret|auth)(\s*[=:]\s*)[^\s\x26;,]+', '$1$2[redacted]'
    if ($t.Length -gt 220) { $t = $t.Substring(0, 220) }
    return $t
}
function Test-Public([string]$ip) {
    $p = $ip.Split('.') | ForEach-Object { [int]$_ }
    if (@($p | Where-Object { $_ -gt 255 }).Count -gt 0) { return $false }
    if ($p[0] -eq 0 -or $p[0] -eq 10 -or $p[0] -eq 127 -or $p[0] -ge 224) { return $false }
    if ($p[0] -eq 172 -and $p[1] -ge 16 -and $p[1] -le 31) { return $false }
    if ($p[0] -eq 192 -and $p[1] -eq 168) { return $false }
    if ($p[0] -eq 169 -and $p[1] -eq 254) { return $false }
    return $true
}
function Get-Newest($f) { if ($f.CreationTime -gt $f.LastWriteTime) { $f.CreationTime } else { $f.LastWriteTime } }

if (-not (Test-Path (Join-Path $root 'config\AppConfig.xml'))) {
    Write-Output 'RESULT: NOT-CONFIRMED SynaMan install folder not found at C:\SynaMan'
    exit 1
}
Write-Output ('Computer: ' + $env:COMPUTERNAME + '  UTC: ' + [DateTime]::UtcNow.ToString('s') + '  Window starts: ' + $since.ToString('s'))

$walkErrors = @()
$all = @(Get-ChildItem $root -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable walkErrors)
if ($walkErrors.Count -gt 0) { $script:gaps += ('files or folders not readable: ' + $walkErrors.Count) }
$logs = @($all | Where-Object { $_.Extension -match '^\.(log|txt|out)$' -or $_.Name -match '\.log' })
$packed = @($logs | Where-Object { $_.Extension -match '^\.(zip|gz|7z)$' })
$logs = @($logs | Where-Object { $_.Extension -notmatch '^\.(zip|gz|7z)$' })
if ($packed.Count -gt 0) { $script:gaps += ('compressed logs not searched: ' + $packed.Count) }

Write-Output '=== 1. Config files'
Get-ChildItem (Join-Path $root 'config') -Recurse -Force -File | Sort-Object LastWriteTime -Descending | Select-Object -First 15 | ForEach-Object {
    Write-Output ('  W=' + $_.LastWriteTime.ToString('s') + ' C=' + $_.CreationTime.ToString('s') + ' ' + $_.FullName.Substring($root.Length + 1))
}
foreach ($f in @($all | Where-Object { $_.Name -match '^(AppConfig\.xml|umap\.dat|reset-token\.key|WorkerMappings\.xml)$' })) {
    Write-Output ('  Watched file ' + $f.FullName + ' W=' + $f.LastWriteTime.ToString('s'))
    if ((Get-Newest $f) -ge $since) { $script:indicators += ('config file changed in window: ' + $f.Name) }
}

Write-Output '=== 2. Request logging and the diagnostic operation (all logs)'
Write-Output ('  Log files: ' + $logs.Count)
try {
    $ops = @($logs | Select-String -Pattern 'operation=([A-Za-z0-9_]+)')
    Write-Output ('  Lines containing operation= : ' + $ops.Count)
    $ops | Group-Object { $_.Matches[0].Groups[1].Value } | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { Write-Output ('    ' + $_.Name + ' x' + $_.Count) }
    $urls = @($logs | Select-String -Pattern '(GET|POST) /|/app\?' | Select-Object -First 5)
    Write-Output ('  Sample request-URL lines (none means URLs may not be logged): ' + $urls.Count)
    $urls | ForEach-Object { Write-Output ('    ' + $_.Filename + ' ' + (Hide-Secret $_.Line)) }
    $hits = @($logs | Select-String -Pattern '\bpsle\b')
    Write-Output ('  Lines naming the diagnostic operation: ' + $hits.Count)
    if ($hits.Count -gt 0) {
        $script:indicators += ('diagnostic operation in logs: ' + $hits.Count)
        $hits | Select-Object -Last 30 | ForEach-Object { Write-Output ('    ' + $_.Filename + ':' + $_.LineNumber + ' ' + (Hide-Secret $_.Line)) }
    }
} catch { $script:gaps += ('log search incomplete: ' + $_.Exception.Message) }

Write-Output '=== 3. Logs written in the window'
$recent = @($logs | Where-Object { $_.LastWriteTime -ge $since } | Sort-Object LastWriteTime -Descending)
if ($recent.Count -eq 0) { $script:gaps += 'no log written in the window' }
$recent | Select-Object -First 15 | ForEach-Object { Write-Output ('  ' + $_.LastWriteTime.ToString('s') + ' ' + $_.Length + ' bytes ' + $_.FullName.Substring($root.Length + 1)) }
try {
    $ips = @{}
    foreach ($m in @($recent | Select-String -Pattern '\b(\d{1,3}\.){3}\d{1,3}\b' -AllMatches)) {
        foreach ($x in $m.Matches) {
            if (Test-Public $x.Value) {
                if (-not $ips.ContainsKey($x.Value)) { $ips[$x.Value] = @(0, (Hide-Secret $m.Line)) }
                $ips[$x.Value][0]++
            }
        }
    }
    Write-Output ('  Distinct public IPv4 addresses in those logs: ' + $ips.Count + ' (top 30, with first line)')
    $ips.GetEnumerator() | Sort-Object { $_.Value[0] } -Descending | Select-Object -First 30 | ForEach-Object { Write-Output ('    ' + $_.Key + ' x' + $_.Value[0] + ' | ' + $_.Value[1]) }
    $acct = @($recent | Select-String -Pattern 'reset|forgot|password|new user|user (created|added)|creat\w* user|upload|\.jspx?\b|log(ged)? ?in')
    Write-Output ('  Account, password, sign-in and upload lines: ' + $acct.Count + ' (last 40)')
    $acct | Select-Object -Last 40 | ForEach-Object { Write-Output ('    ' + $_.Filename + ' ' + (Hide-Secret $_.Line)) }
    $main = @($recent | Where-Object { $_.Name -match '^SynaMan' } | Select-Object -First 1)
    if ($main.Count -gt 0) {
        Write-Output ('  Last 25 lines of ' + $main[0].Name)
        Get-Content $main[0].FullName -Tail 25 | ForEach-Object { Write-Output ('    ' + (Hide-Secret $_)) }
    }
} catch { $script:gaps += ('recent log review incomplete: ' + $_.Exception.Message) }

Write-Output '=== 4. Files changed or created in the window (logs excluded)'
$logNames = @($logs | ForEach-Object { $_.FullName })
$changed = @($all | Where-Object { (Get-Newest $_) -ge $since -and $logNames -notcontains $_.FullName })
Write-Output ('  Count: ' + $changed.Count)
$changed | Sort-Object { Get-Newest $_ } -Descending | Select-Object -First 40 | ForEach-Object { Write-Output ('    W=' + $_.LastWriteTime.ToString('s') + ' C=' + $_.CreationTime.ToString('s') + ' ' + $_.FullName.Substring($root.Length + 1)) }
foreach ($f in @($changed | Where-Object { $_.Extension -match '^\.(jsp|jspx|jar|war|class|exe|dll|bat|cmd|ps1|vbs)$' })) { $script:indicators += ('executable content changed in window: ' + $f.FullName) }

Write-Output '=== 5. Web root content scan (does not rely on file dates)'
if (Test-Path $web) {
    $pages = @(Get-ChildItem $web -Recurse -Force -File | Where-Object { $_.Extension -match '^\.(jsp|jspx|jspf)$' })
    Write-Output ('  Pages scanned: ' + $pages.Count)
    $pattern = 'Runtime\.getRuntime|ProcessBuilder|defineClass|URLClassLoader|ScriptEngine|BASE64Decoder|Base64\.getDecoder|javax\.crypto|cmd\.exe|powershell|/bin/(ba)?sh'
    $found = @($pages | Select-String -Pattern $pattern)
    Write-Output ('  Pages with code-execution patterns: ' + @($found | Group-Object Path).Count)
    $found | Group-Object Path | Select-Object -First 25 | ForEach-Object {
        $f = Get-Item $_.Name
        $words = @($_.Group | ForEach-Object { $_.Matches[0].Value } | Sort-Object -Unique) -join ','
        Write-Output ('    ' + $f.FullName.Substring($web.Length + 1) + ' W=' + $f.LastWriteTime.ToString('s') + ' [' + $words + '] ' + (Get-FileHash $f.FullName -Algorithm SHA256).Hash)
        $script:review += ('page with code-execution pattern: ' + $f.Name)
    }
    $odd = @(Get-ChildItem $web -Recurse -Force -File | Where-Object { $_.Extension -match '^\.(war|class|jar|exe|dll|bat|cmd|ps1|vbs|aspx|php)$' })
    Write-Output ('  Compiled or script files in web root: ' + $odd.Count)
    $odd | Sort-Object { Get-Newest $_ } -Descending | Select-Object -First 15 | ForEach-Object { Write-Output ('    W=' + $_.LastWriteTime.ToString('s') + ' C=' + $_.CreationTime.ToString('s') + ' ' + $_.FullName.Substring($web.Length + 1)) }
} else { $script:gaps += 'web root not found' }

Write-Output '=== 6. Host activity in the window'
$queries = @(
    @{ Label = 'New services'; Log = 'System'; Ids = @(7045) },
    @{ Label = 'Accounts created or added to groups'; Log = 'Security'; Ids = @(4720, 4728, 4732, 4756) },
    @{ Label = 'Password resets by another account'; Log = 'Security'; Ids = @(4724) },
    @{ Label = 'Scheduled tasks created'; Log = 'Security'; Ids = @(4698) },
    @{ Label = 'Audit log cleared'; Log = 'Security'; Ids = @(1102) }
)
foreach ($q in $queries) {
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $q.Log; Id = $q.Ids; StartTime = $since })
    } catch {
        if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { $ev = @() }
        else { $script:gaps += ($q.Label + ' not readable'); continue }
    }
    Write-Output ('  ' + $q.Label + ': ' + $ev.Count)
    $ev | Select-Object -First 10 | ForEach-Object {
        $msg = ($_.Message -replace '\s+', ' ')
        Write-Output ('    ' + $_.TimeCreated.ToString('s') + ' id=' + $_.Id + ' ' + (Hide-Secret $msg))
        $script:review += ($q.Label + ' event ' + $_.Id)
    }
}
try {
    $oldest = Get-WinEvent -LogName Security -MaxEvents 1 -Oldest
    Write-Output ('  Security log starts: ' + $oldest.TimeCreated.ToString('s'))
    if ($oldest.TimeCreated -gt $since) { $script:gaps += 'Security log does not reach back to the window start' }
} catch { $script:gaps += 'Security log start not readable' }
$tasks = @(Get-ChildItem (Join-Path $env:SystemRoot 'System32\Tasks') -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -ge $since })
Write-Output ('  Scheduled task files created: ' + $tasks.Count)
$tasks | Select-Object -First 10 | ForEach-Object { Write-Output ('    ' + $_.CreationTime.ToString('s') + ' ' + $_.FullName) }

$svc = @(Get-WmiObject Win32_Service | Where-Object { $_.Name -eq 'SynaMan' })
if ($svc.Count -gt 0 -and $svc[0].ProcessId -gt 0) {
    $id = $svc[0].ProcessId
    $kids = @(Get-WmiObject Win32_Process | Where-Object { $_.ParentProcessId -eq $id })
    Write-Output ('  SynaMan child processes: ' + (@($kids | ForEach-Object { $_.Name }) -join ', '))
    $out = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $id -and $_.State -ne 'Listen' })
    Write-Output ('  SynaMan connections now: ' + $out.Count)
    $out | Select-Object -First 15 | ForEach-Object { Write-Output ('    ' + $_.LocalPort + ' to ' + $_.RemoteAddress + ':' + $_.RemotePort + ' ' + $_.State) }
} else { $script:gaps += 'SynaMan process not running' }

Write-Output '=== Summary'
foreach ($g in $script:gaps) { Write-Output ('Coverage gap: ' + $g) }
foreach ($i in @($script:indicators | Select-Object -First 20)) { Write-Output ('INDICATOR: ' + $i) }
foreach ($r in @($script:review | Sort-Object -Unique | Select-Object -First 20)) { Write-Output ('REVIEW: ' + $r) }
Write-Output 'No indicator found does not prove the server was not accessed. Config files can be read without leaving a change.'
if ($script:indicators.Count -gt 0) { Write-Output 'RESULT: INDICATORS-FOUND' }
elseif ($script:review.Count -gt 0) { Write-Output 'RESULT: REVIEW' }
else { Write-Output 'RESULT: NO-INDICATORS-FOUND' }
exit 0
# SIG # Begin signature block
# MIIfLwYJKoZIhvcNAQcCoIIfIDCCHxwCAQMxDTALBglghkgBZQMEAgEwewYKKwYB
# BAGCNwIBBKBtBGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCOpxDnIGLLkyMM
# wnJEQ74aixABjQqo8shDJTE86AUc8KCCBIQwggSAMIIC6KADAgECAhAS3SKuPo1H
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
# CisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBkou+b
# bvOulzDu3adpDlvtp4PBa8PutOIVNxbURi+w0jALBgkqhkiG9w0BAQEEggGAj1/6
# z0NgHzfOmVz3jNNJt6gOllpNw9ZdoCQn4z5lxlknT9bLCxBAJDWtZr0xpOcrCiXl
# IlDiurepBdcVskfsmZwIk1PFUGTWV1vOuRK5nRIQdDbYKf+5x9H/kIb0ubpNkzlV
# 3XNMTX4YqxVALEd1YbAaVICk9urUH6qKItFv+e3XoEie1HbnTm8BBuOLyKVSRIv2
# nvUrb2kMeTzT1968o09tA7k2mZ+WjMMmBjtoi5zrPEJs4enF+ADxV+UIVlHdsGT7
# v3f6qUCyXJCwtSJynJXPuP51ANAHKvdpNz6uBix4QA8D36MsmpZrIbq2MusjrfeJ
# J9+lUv/JzAJ3L582v/BV70k7jsuA6dM5q/ccrrt7U4cSzkGG+LtoGyCTDvrtlNA3
# U5FmUYLwHy+O8EEdeYNp0DTwvYpIGA3nPwp/U1f3Ed0S7wE3fIUUpCAuf9zRnSd9
# LKaZczTBYwEXN3/rFViEd4kn8zF159Zdw8Q7W67K/Zx5eP2JKqKnYzcJSHVAoYIX
# gjCCF34GCisGAQQBgjcDAwExghduMIIXagYJKoZIhvcNAQcCoIIXWzCCF1cCAQMx
# DzANBglghkgBZQMEAgEFADCBggYLKoZIhvcNAQkQAQSgcwRxMG8CAQEGCWCGSAGG
# /WwHATAxMA0GCWCGSAFlAwQCAQUABCAriawgWBogX9aLHH2HqSIwEmcnnb5+F3Ho
# EKr4IvtGDQIRAP5GgHTdghAelXqNS/mmcOIYDzIwMjYxMjMxMTQxMjU5WgIIVjF+
# 12Lki6igghM6MIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG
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
# MzExNDEyNTlaMCsGCyqGSIb3DQEJEAIMMRwwGjAYMBYEFFHZq9oDSXPYT0JmrKSC
# SOazacQ5MC8GCSqGSIb3DQEJBDEiBCBhBz/DABJSOF+U3jU7i5+KB994c4TRIRRL
# dMfDzUxrXDA3BgsqhkiG9w0BCRACLzEoMCYwJDAiBCAtoJ2n9BMfn+cttsXm6cll
# Z1WvBD8ep0LMDSEg4UHr/DANBgkqhkiG9w0BAQEFAASCAgCWbtDoJnAEuxsHRuBk
# lYfiElNC+dUWT84Hp2QLHlv7WbevgUPAqpmtwMFsWOnFLLqeGTThRtCm9tDRt0fW
# CNZAle5PQx7Rtj37Ld3AdVK3UR+ukmjsDIZyaxWO0USv4Vp0L31E7FDDN/0WnlHC
# TVjsAbrLGmq/GbvL76X29ap8XoFGksDVC7naFyE1Tui+GR6X5wKjJNMPK4G1CvJs
# cgZaNlU0H17uaLW23YGDCFkgom2MP+75/0FRO/J9q58DoKqmfgCzOlXW3ufjJLrU
# aZf7JHkX2Pwwe/GuCgAY4P1iFJnpya5nqF5a036ypbJQ2HwGCR+BkOBuRkSjwa8F
# /05v+WV3sEl/Tqj4SbIzCsjPaNIE5oA4yEPMhoKh14AccTuu08knPVvkZIHivgk8
# UHRHnaEu/acDBtfnI+/TLeAPAuUvamFRGdKX3nOz1ktTnE7f4NYssJv1t/FL8MSB
# zSchaqce1QkaSMfeON8mxh9UjQkcwJxSc86yLccDYhuxHmZBxbchXX6111j7BfuL
# bAJUvDURQb1CAo9IY4u3IDB9LkXNVkI5yLYNfSMm3kRE1X02u2Biv9YSa3XJILeD
# el2x2YsevHO+PZvZvHbg9wVlLJewc7dI+Zh5X86CHQ9Z9Sex30TnBBgMu4nYrLIy
# 9tO/nv2+IeNL7QiNf48S9XyYSw==
# SIG # End signature block
