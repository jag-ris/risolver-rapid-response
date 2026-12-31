#Requires -Version 4.0
# Look for Group Policy items or SYSTEM services that could be resetting a domain account password.
# Read-only. Changes nothing. Never prints passwords; only reports whether a stored password is present.
$ErrorActionPreference = 'Stop'
$dom = (Get-WmiObject Win32_ComputerSystem).Domain
$pol = Join-Path $env:SystemRoot ('SYSVOL\sysvol\' + $dom + '\Policies')
function Get-GpoName($path) {
    if ($path -notmatch '\{[0-9A-Fa-f-]{36}\}') { return 'unknown' }
    $guid = $Matches[0]
    try {
        $o = [adsi]('LDAP://CN=' + $guid + ',CN=Policies,CN=System,DC=' + ($dom -replace '\.', ',DC='))
        return ('' + $o.displayName + ' ' + $guid)
    } catch { return $guid }
}

Write-Output ('Computer: ' + $env:COMPUTERNAME + '  Policies: ' + $pol)
Write-Output '=== 1. Preference items: users, groups, tasks, services'
foreach ($f in @(Get-ChildItem $pol -Recurse -File -Include 'Groups.xml', 'ScheduledTasks.xml', 'Services.xml')) {
    try {
        $x = [xml](Get-Content $f.FullName -Raw)
        Write-Output ('  ' + (Get-GpoName $f.FullName) + ' ' + $f.Name + ' changed ' + $f.LastWriteTime.ToString('s'))
        foreach ($n in @($x.SelectNodes('//Properties'))) {
            $item = $n.ParentNode
            $stored = 'no'
            if ($n.GetAttribute('cpassword')) { $stored = 'YES' }
            Write-Output ('    ' + $item.LocalName + ' name=' + $item.GetAttribute('name') + ' action=' + $n.GetAttribute('action') + ' user=' + $n.GetAttribute('userName') + $n.GetAttribute('runAs') + $n.GetAttribute('accountName') + ' group=' + $n.GetAttribute('groupName') + ' stored-password=' + $stored)
        }
    } catch { Write-Output ('  unreadable ' + $f.FullName + ': ' + $_.Exception.Message) }
}

Write-Output '=== 2. Policy scripts'
foreach ($f in @(Get-ChildItem $pol -Recurse -File | Where-Object { $_.FullName -match '\\Scripts\\' })) {
    $flag = @(Select-String -Path $f.FullName -Pattern 'net1?(\.exe)?\s+user\s|SetPassword|Set-ADAccountPassword' -ErrorAction SilentlyContinue).Count
    Write-Output ('  ' + (Get-GpoName $f.FullName) + ' ' + $f.Name + ' changed ' + $f.LastWriteTime.ToString('s') + ' password-commands=' + $flag)
}

Write-Output '=== 3. Running non-Windows services as LocalSystem'
Get-WmiObject Win32_Service | Where-Object { $_.State -eq 'Running' -and $_.StartName -eq 'LocalSystem' -and $_.PathName -notmatch '\\Windows\\(system32|SysWOW64|servicing)\\' } | Sort-Object Name | ForEach-Object {
    Write-Output ('  ' + $_.Name + ' | ' + $_.DisplayName + ' | ' + ($_.PathName -replace '^"?([^"]+?\.exe).*$', '$1'))
}
Write-Output 'RESULT: COMPLETE'
exit 0
# SIG # Begin signature block
# MIIfLgYJKoZIhvcNAQcCoIIfHzCCHxsCAQMxDTALBglghkgBZQMEAgEwewYKKwYB
# BAGCNwIBBKBtBGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCA2yZISk/b2e3J8
# KTp2rAQHIy3WmHrR47ySQ+RnIK1t+KCCBIQwggSAMIIC6KADAgECAhAS3SKuPo1H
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
# qGMpWLo4R2F6VC6eEaNKlPFLOswRimE5g7avkWljMYIaADCCGfwCAQEwVjBCMSAw
# HgYDVQQKExdSaXNvbHYgSVQgU29sdXRpb25zIEx0ZDEeMBwGA1UEAxMVUmlzb2x2
# IFNjcmlwdCBTaWduaW5nAhAS3SKuPo1H6Lry0l2vfrkUMAsGCWCGSAFlAwQCAaB8
# MBAGCisGAQQBgjcCAQwxAjAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwG
# CisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDuKlyO
# 0YI0me7xUnIzGK6BUpyJ7FrXge/vRdZUSzAyMzALBgkqhkiG9w0BAQEEggGAlbeL
# vOVADFgl1ZEIKIwA5EDo3RzXGmxosqVCprZ7HEj3kLcgxlfU1cINkZ+GirpcVORz
# leXHy7TtZNX7c02x8WorBeqRMcibVv4aOogNO4PpO+S62fPuZelRBJ9mVpGOWA4l
# O1Ve5vWMrXlRO273FfVAG4hJ7XXWse5S3Mp5kbnMeBQkHn6SN/grKXxxNzLIt2Hu
# 8QUAHoFZJIlXtAnWwRifUb9Vi22us6dw9LAeYnu0rZTKNum/olF0bCBNCHZERff6
# NUpqN2CMOL4uWgYv7z2Ajr3U7rArpzF7DBE1QcoO0YJPYLYR99l4l9SPlUgwOuBn
# 798t575MZdSfxYSw9+vBeVGpx4qDLE1NVePZRmFf582OvQXOOCF9QXkGzWzAsmPE
# 4cc579mIXUJsL4ZWYImY5Tkl84nSsG1OosGPMlC4a9kfSPpOsNmY1giUSya/fXXp
# pabO1gVXancxnxMmHKJkWY+BA3J53DhIijc8Ysq+NBMjqA/BsdXNxloQBADSoYIX
# gTCCF30GCisGAQQBgjcDAwExghdtMIIXaQYJKoZIhvcNAQcCoIIXWjCCF1YCAQMx
# DzANBglghkgBZQMEAgEFADCBgQYLKoZIhvcNAQkQAQSgcgRwMG4CAQEGCWCGSAGG
# /WwHATAxMA0GCWCGSAFlAwQCAQUABCCicXV54pRTnK0oTfq5ZHvwTDp0oxOrv4i/
# r7IRUsSOdAIQK6iuDE68OLVSf6CGGc/jzBgPMjAyNjEyMzExNDMzMjFaAgg+DsQ7
# zf/mFaCCEzowggWNMIIEdaADAgECAhAOmxiO+dAt5+/bUOIIQBhaMA0GCSqGSIb3
# DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAX
# BgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNVBAMTG0RpZ2lDZXJ0IEFzc3Vy
# ZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBaFw0zMTExMDkyMzU5NTlaMGIx
# CzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3
# dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBH
# NDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAL/mkHNo3rvkXUo8MCIw
# aTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3EMB/zG6Q4FutWxpdtHauyefLK
# EdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKyunWZanMylNEQRBAu34LzB4Tm
# dDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsFxl7sWxq868nPzaw0QF+xembu
# d8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU15zHL2pNe3I6PgNq2kZhAkHnD
# eMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJBMtfbBHMqbpEBfCFM1LyuGwN1
# XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObURWBf3JFxGj2T3wWmIdph2PVld
# QnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6nj3cAORFJYm2mkQZK37AlLTS
# YW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxBYKqxYxhElRp2Yn72gLD76GSm
# M9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5SUUd0viastkF13nqsX40/ybzT
# QRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+xq4aLT8LWRV+dIPyhHsXAj6Kx
# fgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIBNjAPBgNVHRMBAf8EBTADAQH/
# MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwPTzAfBgNVHSMEGDAWgBRF66Kv
# 9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMCAYYweQYIKwYBBQUHAQEEbTBr
# MCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wQwYIKwYBBQUH
# MAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydEFzc3VyZWRJ
# RFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0aHR0cDovL2NybDMuZGlnaWNl
# cnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENBLmNybDARBgNVHSAECjAIMAYG
# BFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0NcVec4X6CjdBs9thbX979XB72a
# rKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnovLbc47/T/gLn4offyct4kvFID
# yE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65ZyoUi0mcudT6cGAxN3J0TU53/o
# Wajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFWjuyk1T3osdz9HNj0d1pcVIxv
# 76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPFmCLBsln1VWvPJ6tsds5vIy30
# fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9ztwGpn1eqXijiuZQwgga0MIIE
# nKADAgECAhANx6xXBf8hmS5AQyIMOkmGMA0GCSqGSIb3DQEBCwUAMGIxCzAJBgNV
# BAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdp
# Y2VydC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDAeFw0y
# NTA1MDcwMDAwMDBaFw0zODAxMTQyMzU5NTlaMGkxCzAJBgNVBAYTAlVTMRcwFQYD
# VQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBH
# NCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTEwggIiMA0GCSqG
# SIb3DQEBAQUAA4ICDwAwggIKAoICAQC0eDHTCphBcr48RsAcrHXbo0ZodLRRF51N
# rY0NlLWZloMsVO1DahGPNRcybEKq+RuwOnPhof6pvF4uGjwjqNjfEvUi6wuim5ba
# p+0lgloM2zX4kftn5B1IpYzTqpyFQ/4Bt0mAxAHeHYNnQxqXmRinvuNgxVBdJkf7
# 7S2uPoCj7GH8BLuxBG5AvftBdsOECS1UkxBvMgEdgkFiDNYiOTx4OtiFcMSkqTtF
# 2hfQz3zQSku2Ws3IfDReb6e3mmdglTcaarps0wjUjsZvkgFkriK9tUKJm/s80Fio
# cSk1VYLZlDwFt+cVFBURJg6zMUjZa/zbCclF83bRVFLeGkuAhHiGPMvSGmhgaTzV
# yhYn4p0+8y9oHRaQT/aofEnS5xLrfxnGpTXiUOeSLsJygoLPp66bkDX1ZlAeSpQl
# 92QOMeRxykvq6gbylsXQskBBBnGy3tW/AMOMCZIVNSaz7BX8VtYGqLt9MmeOreGP
# RdtBx3yGOP+rx3rKWDEJlIqLXvJWnY0v5ydPpOjL6s36czwzsucuoKs7Yk/ehb//
# Wx+5kMqIMRvUBDx6z1ev+7psNOdgJMoiwOrUG2ZdSoQbU2rMkpLiQ6bGRinZbI4O
# Lu9BMIFm1UUl9VnePs6BaaeEWvjJSjNm2qA+sdFUeEY0qVjPKOWug/G6X5uAiynM
# 7Bu2ayBjUwIDAQABo4IBXTCCAVkwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4E
# FgQU729TSunkBnx6yuKQVvYv1Ensy04wHwYDVR0jBBgwFoAU7NfjgtJxXWRM3y5n
# P+e6mK4cD08wDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUFBwMIMHcG
# CCsGAQUFBwEBBGswaTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQu
# Y29tMEEGCCsGAQUFBzAChjVodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGln
# aUNlcnRUcnVzdGVkUm9vdEc0LmNydDBDBgNVHR8EPDA6MDigNqA0hjJodHRwOi8v
# Y3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNybDAgBgNV
# HSAEGTAXMAgGBmeBDAEEAjALBglghkgBhv1sBwEwDQYJKoZIhvcNAQELBQADggIB
# ABfO+xaAHP4HPRF2cTC9vgvItTSmf83Qh8WIGjB/T8ObXAZz8OjuhUxjaaFdleMM
# 0lBryPTQM2qEJPe36zwbSI/mS83afsl3YTj+IQhQE7jU/kXjjytJgnn0hvrV6hqW
# Gd3rLAUt6vJy9lMDPjTLxLgXf9r5nWMQwr8Myb9rEVKChHyfpzee5kH0F8HABBgr
# 0UdqirZ7bowe9Vj2AIMD8liyrukZ2iA/wdG2th9y1IsA0QF8dTXqvcnTmpfeQh35
# k5zOCPmSNq1UH410ANVko43+Cdmu4y81hjajV/gxdEkMx1NKU4uHQcKfZxAvBAKq
# MVuqte69M9J6A47OvgRaPs+2ykgcGV00TYr2Lr3ty9qIijanrUR3anzEwlvzZiiy
# fTPjLbnFRsjsYg39OlV8cipDoq7+qNNjqFzeGxcytL5TTLL4ZaoBdqbhOhZ3ZRDU
# phPvSRmMThi0vw9vODRzW6AxnJll38F0cuJG7uEBYTptMSbhdhGQDpOXgpIUsWTj
# d6xpR6oaQf/DJbg3s6KCLPAlZ66RzIg9sC+NJpud/v4+7RWsWCiKi9EOLLHfMR2Z
# yJ/+xhCx9yHbxtl5TPau1j/1MIDpMPx0LckTetiSuEtQvLsNz3Qbp7wGWqbIiOWC
# nb5WqxL3/BAPvIXKUjPSxyZsq8WhbaM2tszWkPZPubdcMIIG7TCCBNWgAwIBAgIQ
# CE/cM09+RU7bww+P+ZIYNTANBgkqhkiG9w0BAQsFADBpMQswCQYDVQQGEwJVUzEX
# MBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0
# ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMB4XDTI2
# MDgwNTAwMDAwMFoXDTM3MTEwNDIzNTk1OVowYzELMAkGA1UEBhMCVVMxFzAVBgNV
# BAoTDkRpZ2lDZXJ0LCBJbmMuMTswOQYDVQQDEzJEaWdpQ2VydCBTSEEyNTYgUlNB
# NDA5NiBUaW1lc3RhbXAgUmVzcG9uZGVyIDIwMjYgMTCCAiIwDQYJKoZIhvcNAQEB
# BQADggIPADCCAgoCggIBALZ7pvLJ/s1K+NSbTGWz/TjGMPh8CQ6RucZCLv5anHzW
# JjF/NWJrFIhy24fcpKXlgRiky4WAawDfU3YP0BMxt9l3Dm5oCG5Z69AqEN1kgHg2
# epx+l+lZBcmJCcN0ASURML5uFIS80sZsDwO3BSkUxDjLJhBI+qiZP3aixAC/qEGL
# jsBNlLol9VZ7pfGEXiMlneJIC5/YKuizVzNFKZZEeoy/0B8Zm+nzKBgSWG52lCO1
# w+nCg6XpCtklTJXeIg283hw7TmmsZXR+SMbjbrEOvZ3fP2VxIgeR28Y90ZStd3F9
# VuA5RVynb/whITPAo9b75Zr4Ta6Mj3URm26QZYMn/FnbuTegcoRcFEZ9FOqM5T6M
# Tdtr/n74lIT/ug0eeOzmZ6QTFg33otX+bFRsIolvykE1jive4PuESaT8zzVeFWDA
# MDtozNgLctkGD1ZjkEyZtJrLl5ya0m5doH/ScpaZCZVl6pNUOCybMc/kxC6EAmSJ
# Y24L0yYKD1Nkddsnb/ItVKi/2nXpQNMu1PT5prW83vV8d67WowuUs0HdY4H8AMLG
# vdL/WHEj3ZnqMqAQQP9u3Ai9t+5eQ02GDwy0ODjdzi0xlp70W+ow63/0++YDEX1M
# 0iwgUHwbrJvfpklkZQvw3+kv3vUPItdwroczk9icflf55W1zOEKAcJVAIXpcMCU9
# AgMBAAGjggGVMIIBkTAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQUyWOKMC7USvtu
# lPPm40B+9ezN4jAfBgNVHSMEGDAWgBTvb1NK6eQGfHrK4pBW9i/USezLTjAOBgNV
# HQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYBBQUHAwgwgZUGCCsGAQUFBwEB
# BIGIMIGFMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wXQYI
# KwYBBQUHMAKGUWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRy
# dXN0ZWRHNFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNydDBfBgNV
# HR8EWDBWMFSgUqBQhk5odHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRU
# cnVzdGVkRzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcmwwIAYD
# VR0gBBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4IC
# AQCNxTphHp1SCt+ZrAmAfn0oQLFr0mLywSLaDXQIENoyKqxrFbJblzCVP/pkXmwX
# OdrOpWygLzlT12os5ipDCy35RBCg2UMeApEtrfGhz45F4Wt4WGdNdIbRWt3YTYJm
# pR+b7lr4d7Uwn+H600u4D7RnOGf8Wj4UNgAdZkfHhHv1mx9EVh71SJelcEN/oORS
# jXzdjfw1iZH9d8Nh/thn6hH23d+VsPAr6GAYyzSA02nXD1nYLI7Ijmiv+xLCiYC4
# 1DSFYL3GhTiy0PxpawPtGRyaBVGzq+UiTfM8pD7KVyF5aQyWP4KhVGUUTnmm/RlY
# JoW3TiXA/+t0YcT2oRVBm3JETjajHug2AL+v5jhtKVnd3D0rbHXEu27o+Q8p4sEW
# PMqKDB+qbceb6T/6WcwTwXmQ9lOCLLYcsQeSWmvKqzpAec9etE14jOQAzLKWdE3w
# /TCaKtLRaRT7LCkRYVnhA2D73FLje1O5b3HR5eHs0NzU/+xX7NbEdcofy0W3Wdwd
# 1XOqtlpg/JgwtKfZM5dqO94lbUveOiJBI+xZEbGRsMNbXmMREUTgu+Oca7Y73MPW
# cslIx2VhkSKSXjDbD6rgg39H5Mh7QfieAIjWagkJNt68Yfim6cjEzVSiLSeZfdkr
# 5dtFPTW6jATlWJdYeeDRGCyatf8R1hSjzSvdN8yWQPT9gzGCA3wwggN4AgEBMH0w
# aTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQD
# EzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1
# NiAyMDI1IENBMQIQCE/cM09+RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKCB0TAa
# BgkqhkiG9w0BCQMxDQYLKoZIhvcNAQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI2MTIz
# MTE0MzMyMVowKwYLKoZIhvcNAQkQAgwxHDAaMBgwFgQUUdmr2gNJc9hPQmaspIJI
# 5rNpxDkwLwYJKoZIhvcNAQkEMSIEIEujolk4Uy25I2DpHoBis3fThtLGiXziY/FG
# PB7JwT3kMDcGCyqGSIb3DQEJEAIvMSgwJjAkMCIEIC2gnaf0Ex+f5y22xebpyWVn
# Va8EPx6nQswNISDhQev8MA0GCSqGSIb3DQEBAQUABIICAK+QrSVSfFZ0mw5we+ar
# gD3n7W1eww+64ZrANy2FqPmZohwYzi391XSJJfXMJmrVJqOVinVkcdGTfj6w9zWg
# i7Ead+G29FbjrGPnFNhFxNdesvHSour0qoe+ATNtdEm1Ah/ymH9qckJaVGNj12CZ
# qQbfpJwyecYTbbUGS9EJo77EX6lZnv7/hEBaaOklo1oSw6028NviW8zGZjL5o5Tp
# Zb6PhiLDPe2zshQkfd7mcZQlpL10s/QobjjMAsiBSJpsXi7RKi9QU/8gWlR6TlaZ
# lCaKoqJ27QzQU3KafA3VAFAKCloX0QEy/mYFs6ZeZg/CcQRPAE63BJwXdsTpd3X/
# 7abbPFDkRGveCUMttFr17e8lUuhHYFjSxRY8ltdStLhVB+H4UM30U43xoG4ZoFWH
# dxQbA8BC3GEJY/L2q24dFTYSSy6AaUIJ8qr+brb+BC3uE19N7E74rCXvelvo9X4q
# 6nGALV7vXBXzKwSlCCpJhuZx7Dx9jvp+g4hHmqEPFhSmFTea5HOZScgfRAroCZmr
# 8Y+r4k/7GGLSv/83ryfk7itmGhT0qeoMgcIMGpN+WXcDfAGNgktEDkNN87ZfAin4
# aBLSZBR4z3AOiTJ/qWPnPl/MmSWt9gaSHl8sztdBHgPnPa932v0OWfJiTyXJXkUL
# Jhq1hN87qdlZpAqhhVxukeVR
# SIG # End signature block
