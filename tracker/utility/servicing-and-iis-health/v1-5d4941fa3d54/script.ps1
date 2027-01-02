#Requires -Version 4.0
# Read-only local servicing, boot and IIS health evidence. No restarts or changes.
$ErrorActionPreference='Stop'
function Out-Evidence($name,$data){Write-Host ($name+': '+(ConvertTo-Json -InputObject $data -Depth 6 -Compress))}
try {
 $os=Get-WmiObject Win32_OperatingSystem
 $cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
 Out-Evidence 'State' @{utc=[DateTime]::UtcNow.ToString('o');bootUtc=$os.ConvertToDateTime($os.LastBootUpTime).ToUniversalTime().ToString('o');build=$cv.CurrentBuildNumber;revision=$cv.UBR;os=$os.Caption}
} catch {Out-Evidence 'StateError' $_.FullyQualifiedErrorId}
try {
 $sys=New-Object -ComObject Microsoft.Update.SystemInfo
 $ses=New-Object -ComObject Microsoft.Update.Session
 $ins=$ses.CreateUpdateInstaller()
 Out-Evidence 'UpdateState' @{rebootRequired=$sys.RebootRequired;installerBusy=$ins.IsBusy}
} catch {Out-Evidence 'UpdateStateError' @{id=$_.FullyQualifiedErrorId;hresult=$_.Exception.HResult}}
Out-Evidence 'ServicingProcesses' @(Get-Process -ErrorAction SilentlyContinue | Where-Object {$_.ProcessName -match '^(TiWorker|TrustedInstaller|wusa|wuauclt|shutdown)$'} | Select-Object ProcessName,Id,CPU,WorkingSet64)
foreach($log in @('System','Setup')){
 try {Out-Evidence ($log+'Latest') @(Get-WinEvent -LogName $log -MaxEvents 12 | Select-Object TimeCreated,Id,ProviderName,LevelDisplayName)}
 catch {Out-Evidence ($log+'Error') $_.FullyQualifiedErrorId}
}
Out-Evidence 'ServicingLogMetadata' @(Get-Item "$env:windir\Logs\CBS\CBS.log" -ErrorAction SilentlyContinue | Select-Object Length,LastWriteTimeUtc)
try{
 $dll=Join-Path $env:windir 'System32\inetsrv\Microsoft.Web.Administration.dll'
 if(Test-Path -LiteralPath $dll){
  [void][Reflection.Assembly]::LoadFrom($dll)
  $m=New-Object Microsoft.Web.Administration.ServerManager
  try{
   $rows=@()
   foreach($site in $m.Sites){foreach($app in $site.Applications){
    $c=$m.GetWebConfiguration($site.Name,$app.Path)
    $auth=$c.GetSection('system.web/authentication')
    $z=$c.GetSection('system.web/authorization').GetCollection()
    $deny=0
    foreach($rule in $z){if($rule.ElementTagName -eq 'deny'){$deny++}}
    $rows+=[pscustomobject]@{site=$site.Name;app=$app.Path;state=[string]$site.State;pool=$app.ApplicationPoolName;runtime=$m.ApplicationPools[$app.ApplicationPoolName].ManagedRuntimeVersion;authenticationMode=[string]$auth.GetAttributeValue('mode');urlAuthorizationRuleCount=$z.Count;denyRuleCount=$deny}
   }}
   Out-Evidence 'IISApplications' $rows
  } finally{$m.Dispose()}
 } else {Out-Evidence 'IISManagementLibrary' 'Not present'}
}catch{Out-Evidence 'IISError' $_.FullyQualifiedErrorId}
Write-Output 'RESULT: LOCAL-EVIDENCE-COLLECTED-NO-CHANGES'
exit 0
# SIG # Begin signature block
# MIIfMAYJKoZIhvcNAQcCoIIfITCCHx0CAQMxDTALBglghkgBZQMEAgEwewYKKwYB
# BAGCNwIBBKBtBGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAfS5e66SsIWM+E
# i1SS7BUU0qsI0s2g7shpe4fINgFzgqCCBIQwggSAMIIC6KADAgECAhAS3SKuPo1H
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
# qGMpWLo4R2F6VC6eEaNKlPFLOswRimE5g7avkWljMYIaAjCCGf4CAQEwVjBCMSAw
# HgYDVQQKExdSaXNvbHYgSVQgU29sdXRpb25zIEx0ZDEeMBwGA1UEAxMVUmlzb2x2
# IFNjcmlwdCBTaWduaW5nAhAS3SKuPo1H6Lry0l2vfrkUMAsGCWCGSAFlAwQCAaB8
# MBAGCisGAQQBgjcCAQwxAjAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwG
# CisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCA7y0YX
# 70O2X+olcZlH0BBxpUxyRLJCFQZ7I58piR/QNTALBgkqhkiG9w0BAQEEggGAet3D
# dwxKqCe/mCwD3pJHUC10p8dscSMlw3CeEwDFAkqkV5V40p2I2qYR0phqCTB+sK7z
# zV1IjB+84GMEuaAuNP0ba20V0XpRtzutHYLMcjeJdC65XPviwLjEKxiAF9mPYiAN
# 1NPOT3TtZiPCWTYYNHtUFuHWI3W06Mate/q2Ro29zeFw6HtLdFyNOkWncy5a97VP
# 1j2JGK7OOzRA5aCj8Axy4ToMlRsOP8ZSFwvHDoQJkPfK8KArsVXmwS3z+tLodfok
# CkgTmchPRTwPztLcLEQFYTT/CD/dfb9WfzohJPHvo+JEqQcbFw8v2ruOcH7opLP4
# dkasecUGpISW+cpN+8vuOAoWYb+qgbdbzzm+FQJctEPYJ7Eh8/UteX1uXSwyvyDh
# mu9GlU27k5Y/2qokW3L/4xTl6UaILRDxzai+HeXFdfDGfsiKxtfHv/spp96xmja9
# WIF3ctrHf8v+TCshRtuc/QkHAgtjY7q+1Cq4bMidv0h/838F9T/2X9RNP+uIoYIX
# gzCCF38GCisGAQQBgjcDAwExghdvMIIXawYJKoZIhvcNAQcCoIIXXDCCF1gCAQMx
# DzANBglghkgBZQMEAgEFADCBgwYLKoZIhvcNAQkQAQSgdARyMHACAQEGCWCGSAGG
# /WwHATAxMA0GCWCGSAFlAwQCAQUABCCn/OXraPfEdN4lVEkspMDz1bG/E5dgOw37
# qjv10724/wIRALX2qxrkWz1+LM31e6kPnhYYDzIwMjcwMTAyMDEzNDA3WgIJAIK3
# Cq6cSn07oIITOjCCBY0wggR1oAMCAQICEA6bGI750C3n79tQ4ghAGFowDQYJKoZI
# hvcNAQEMBQAwZTELMAkGA1UEBhMCVVMxFTATBgNVBAoTDERpZ2lDZXJ0IEluYzEZ
# MBcGA1UECxMQd3d3LmRpZ2ljZXJ0LmNvbTEkMCIGA1UEAxMbRGlnaUNlcnQgQXNz
# dXJlZCBJRCBSb290IENBMB4XDTIyMDgwMTAwMDAwMFoXDTMxMTEwOTIzNTk1OVow
# YjELMAkGA1UEBhMCVVMxFTATBgNVBAoTDERpZ2lDZXJ0IEluYzEZMBcGA1UECxMQ
# d3d3LmRpZ2ljZXJ0LmNvbTEhMB8GA1UEAxMYRGlnaUNlcnQgVHJ1c3RlZCBSb290
# IEc0MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAv+aQc2jeu+RdSjww
# IjBpM+zCpyUuySE98orYWcLhKac9WKt2ms2uexuEDcQwH/MbpDgW61bGl20dq7J5
# 8soR0uRf1gU8Ug9SH8aeFaV+vp+pVxZZVXKvaJNwwrK6dZlqczKU0RBEEC7fgvMH
# hOZ0O21x4i0MG+4g1ckgHWMpLc7sXk7Ik/ghYZs06wXGXuxbGrzryc/NrDRAX7F6
# Zu53yEioZldXn1RYjgwrt0+nMNlW7sp7XeOtyU9e5TXnMcvak17cjo+A2raRmECQ
# ecN4x7axxLVqGDgDEI3Y1DekLgV9iPWCPhCRcKtVgkEy19sEcypukQF8IUzUvK4b
# A3VdeGbZOjFEmjNAvwjXWkmkwuapoGfdpCe8oU85tRFYF/ckXEaPZPfBaYh2mHY9
# WV1CdoeJl2l6SPDgohIbZpp0yt5LHucOY67m1O+SkjqePdwA5EUlibaaRBkrfsCU
# tNJhbesz2cXfSwQAzH0clcOP9yGyshG3u3/y1YxwLEFgqrFjGESVGnZifvaAsPvo
# ZKYz0YkH4b235kOkGLimdwHhD5QMIR2yVCkliWzlDlJRR3S+Jqy2QXXeeqxfjT/J
# vNNBERJb5RBQ6zHFynIWIgnffEx1P2PsIV/EIFFrb7GrhotPwtZFX50g/KEexcCP
# orF+CiaZ9eRpL5gdLfXZqbId5RsCAwEAAaOCATowggE2MA8GA1UdEwEB/wQFMAMB
# Af8wHQYDVR0OBBYEFOzX44LScV1kTN8uZz/nupiuHA9PMB8GA1UdIwQYMBaAFEXr
# oq/0ksuCMS1Ri6enIZ3zbcgPMA4GA1UdDwEB/wQEAwIBhjB5BggrBgEFBQcBAQRt
# MGswJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBDBggrBgEF
# BQcwAoY3aHR0cDovL2NhY2VydHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJl
# ZElEUm9vdENBLmNydDBFBgNVHR8EPjA8MDqgOKA2hjRodHRwOi8vY3JsMy5kaWdp
# Y2VydC5jb20vRGlnaUNlcnRBc3N1cmVkSURSb290Q0EuY3JsMBEGA1UdIAQKMAgw
# BgYEVR0gADANBgkqhkiG9w0BAQwFAAOCAQEAcKC/Q1xV5zhfoKN0Gz22Ftf3v1cH
# vZqsoYcs7IVeqRq7IviHGmlUIu2kiHdtvRoU9BNKei8ttzjv9P+Aufih9/Jy3iS8
# UgPITtAq3votVs/59PesMHqai7Je1M/RQ0SbQyHrlnKhSLSZy51PpwYDE3cnRNTn
# f+hZqPC/Lwum6fI0POz3A8eHqNJMQBk1RmppVLC4oVaO7KTVPeix3P0c2PR3WlxU
# jG/voVA9/HYJaISfb8rbII01YBwCA8sgsKxYoA5AY8WYIsGyWfVVa88nq2x2zm8j
# LfR+cWojayL/ErhULSd+2DrZ8LaHlv1b0VysGMNNn3O3AamfV6peKOK5lDCCBrQw
# ggScoAMCAQICEA3HrFcF/yGZLkBDIgw6SYYwDQYJKoZIhvcNAQELBQAwYjELMAkG
# A1UEBhMCVVMxFTATBgNVBAoTDERpZ2lDZXJ0IEluYzEZMBcGA1UECxMQd3d3LmRp
# Z2ljZXJ0LmNvbTEhMB8GA1UEAxMYRGlnaUNlcnQgVHJ1c3RlZCBSb290IEc0MB4X
# DTI1MDUwNzAwMDAwMFoXDTM4MDExNDIzNTk1OVowaTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMTCCAiIwDQYJ
# KoZIhvcNAQEBBQADggIPADCCAgoCggIBALR4MdMKmEFyvjxGwBysddujRmh0tFEX
# nU2tjQ2UtZmWgyxU7UNqEY81FzJsQqr5G7A6c+Gh/qm8Xi4aPCOo2N8S9SLrC6Kb
# ltqn7SWCWgzbNfiR+2fkHUiljNOqnIVD/gG3SYDEAd4dg2dDGpeZGKe+42DFUF0m
# R/vtLa4+gKPsYfwEu7EEbkC9+0F2w4QJLVSTEG8yAR2CQWIM1iI5PHg62IVwxKSp
# O0XaF9DPfNBKS7Zazch8NF5vp7eaZ2CVNxpqumzTCNSOxm+SAWSuIr21Qomb+zzQ
# WKhxKTVVgtmUPAW35xUUFREmDrMxSNlr/NsJyUXzdtFUUt4aS4CEeIY8y9IaaGBp
# PNXKFifinT7zL2gdFpBP9qh8SdLnEut/GcalNeJQ55IuwnKCgs+nrpuQNfVmUB5K
# lCX3ZA4x5HHKS+rqBvKWxdCyQEEGcbLe1b8Aw4wJkhU1JrPsFfxW1gaou30yZ46t
# 4Y9F20HHfIY4/6vHespYMQmUiote8ladjS/nJ0+k6MvqzfpzPDOy5y6gqztiT96F
# v/9bH7mQyogxG9QEPHrPV6/7umw052AkyiLA6tQbZl1KhBtTasySkuJDpsZGKdls
# jg4u70EwgWbVRSX1Wd4+zoFpp4Ra+MlKM2baoD6x0VR4RjSpWM8o5a6D8bpfm4CL
# KczsG7ZrIGNTAgMBAAGjggFdMIIBWTASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1Ud
# DgQWBBTvb1NK6eQGfHrK4pBW9i/USezLTjAfBgNVHSMEGDAWgBTs1+OC0nFdZEzf
# Lmc/57qYrhwPTzAOBgNVHQ8BAf8EBAMCAYYwEwYDVR0lBAwwCgYIKwYBBQUHAwgw
# dwYIKwYBBQUHAQEEazBpMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2Vy
# dC5jb20wQQYIKwYBBQUHMAKGNWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9E
# aWdpQ2VydFRydXN0ZWRSb290RzQuY3J0MEMGA1UdHwQ8MDowOKA2oDSGMmh0dHA6
# Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRSb290RzQuY3JsMCAG
# A1UdIAQZMBcwCAYGZ4EMAQQCMAsGCWCGSAGG/WwHATANBgkqhkiG9w0BAQsFAAOC
# AgEAF877FoAc/gc9EXZxML2+C8i1NKZ/zdCHxYgaMH9Pw5tcBnPw6O6FTGNpoV2V
# 4wzSUGvI9NAzaoQk97frPBtIj+ZLzdp+yXdhOP4hCFATuNT+ReOPK0mCefSG+tXq
# GpYZ3essBS3q8nL2UwM+NMvEuBd/2vmdYxDCvwzJv2sRUoKEfJ+nN57mQfQXwcAE
# GCvRR2qKtntujB71WPYAgwPyWLKu6RnaID/B0ba2H3LUiwDRAXx1Neq9ydOal95C
# HfmTnM4I+ZI2rVQfjXQA1WSjjf4J2a7jLzWGNqNX+DF0SQzHU0pTi4dBwp9nEC8E
# AqoxW6q17r0z0noDjs6+BFo+z7bKSBwZXTRNivYuve3L2oiKNqetRHdqfMTCW/Nm
# KLJ9M+MtucVGyOxiDf06VXxyKkOirv6o02OoXN4bFzK0vlNMsvhlqgF2puE6Fndl
# ENSmE+9JGYxOGLS/D284NHNboDGcmWXfwXRy4kbu4QFhOm0xJuF2EZAOk5eCkhSx
# ZON3rGlHqhpB/8MluDezooIs8CVnrpHMiD2wL40mm53+/j7tFaxYKIqL0Q4ssd8x
# HZnIn/7GELH3IdvG2XlM9q7WP/UwgOkw/HQtyRN62JK4S1C8uw3PdBunvAZapsiI
# 5YKdvlarEvf8EA+8hcpSM9LHJmyrxaFtoza2zNaQ9k+5t1wwggbtMIIE1aADAgEC
# AhAIT9wzT35FTtvDD4/5khg1MA0GCSqGSIb3DQEBCwUAMGkxCzAJBgNVBAYTAlVT
# MRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1
# c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTEwHhcN
# MjYwODA1MDAwMDAwWhcNMzcxMTA0MjM1OTU5WjBjMQswCQYDVQQGEwJVUzEXMBUG
# A1UEChMORGlnaUNlcnQsIEluYy4xOzA5BgNVBAMTMkRpZ2lDZXJ0IFNIQTI1NiBS
# U0E0MDk2IFRpbWVzdGFtcCBSZXNwb25kZXIgMjAyNiAxMIICIjANBgkqhkiG9w0B
# AQEFAAOCAg8AMIICCgKCAgEAtnum8sn+zUr41JtMZbP9OMYw+HwJDpG5xkIu/lqc
# fNYmMX81YmsUiHLbh9ykpeWBGKTLhYBrAN9Tdg/QEzG32XcObmgIblnr0CoQ3WSA
# eDZ6nH6X6VkFyYkJw3QBJREwvm4UhLzSxmwPA7cFKRTEOMsmEEj6qJk/dqLEAL+o
# QYuOwE2UuiX1Vnul8YReIyWd4kgLn9gq6LNXM0UplkR6jL/QHxmb6fMoGBJYbnaU
# I7XD6cKDpekK2SVMld4iDbzeHDtOaaxldH5IxuNusQ69nd8/ZXEiB5Hbxj3RlK13
# cX1W4DlFXKdv/CEhM8Cj1vvlmvhNroyPdRGbbpBlgyf8Wdu5N6ByhFwURn0U6ozl
# PoxN22v+fviUhP+6DR547OZnpBMWDfei1f5sVGwiiW/KQTWOK97g+4RJpPzPNV4V
# YMAwO2jM2Aty2QYPVmOQTJm0msuXnJrSbl2gf9JylpkJlWXqk1Q4LJsxz+TELoQC
# ZIljbgvTJgoPU2R12ydv8i1UqL/adelA0y7U9Pmmtbze9Xx3rtajC5SzQd1jgfwA
# wsa90v9YcSPdmeoyoBBA/27cCL237l5DTYYPDLQ4ON3OLTGWnvRb6jDrf/T75gMR
# fUzSLCBQfBusm9+mSWRlC/Df6S/e9Q8i13CuhzOT2Jx+V/nlbXM4QoBwlUAhelww
# JT0CAwEAAaOCAZUwggGRMAwGA1UdEwEB/wQCMAAwHQYDVR0OBBYEFBTJY4owLtRK
# +26U8+bjQH717M3iMB8GA1UdIwQYMBaAFO9vU0rp5AZ8esrikFb2L9RJ7MtOMA4G
# A1UdDwEB/wQEAwIHgDAWBgNVHSUBAf8EDDAKBggrBgEFBQcDCDCBlQYIKwYBBQUH
# AQEEgYgwgYUwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBd
# BggrBgEFBQcwAoZRaHR0cDovL2NhY2VydHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0
# VHJ1c3RlZEc0VGltZVN0YW1waW5nUlNBNDA5NlNIQTI1NjIwMjVDQTEuY3J0MF8G
# A1UdHwRYMFYwVKBSoFCGTmh0dHA6Ly9jcmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2Vy
# dFRydXN0ZWRHNFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNybDAg
# BgNVHSAEGTAXMAgGBmeBDAEEAjALBglghkgBhv1sBwEwDQYJKoZIhvcNAQELBQAD
# ggIBAI3FOmEenVIK35msCYB+fShAsWvSYvLBItoNdAgQ2jIqrGsVsluXMJU/+mRe
# bBc52s6lbKAvOVPXaizmKkMLLflEEKDZQx4CkS2t8aHPjkXha3hYZ010htFa3dhN
# gmalH5vuWvh3tTCf4frTS7gPtGc4Z/xaPhQ2AB1mR8eEe/WbH0RWHvVIl6VwQ3+g
# 5FKNfN2N/DWJkf13w2H+2GfqEfbd35Ww8CvoYBjLNIDTadcPWdgsjsiOaK/7EsKJ
# gLjUNIVgvcaFOLLQ/GlrA+0ZHJoFUbOr5SJN8zykPspXIXlpDJY/gqFUZRROeab9
# GVgmhbdOJcD/63RhxPahFUGbckRONqMe6DYAv6/mOG0pWd3cPStsdcS7buj5Dyni
# wRY8yooMH6ptx5vpP/pZzBPBeZD2U4IsthyxB5Jaa8qrOkB5z160TXiM5ADMspZ0
# TfD9MJoq0tFpFPssKRFhWeEDYPvcUuN7U7lvcdHl4ezQ3NT/7Ffs1sR1yh/LRbdZ
# 3B3Vc6q2WmD8mDC0p9kzl2o73iVtS946IkEj7FkRsZGww1teYxERROC745xrtjvc
# w9ZyyUjHZWGRIpJeMNsPquCDf0fkyHtB+J4AiNZqCQk23rxh+KbpyMTNVKItJ5l9
# 2Svl20U9NbqMBOVYl1h54NEYLJq1/xHWFKPNK903zJZA9P2DMYIDfDCCA3gCAQEw
# fTBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNV
# BAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hB
# MjU2IDIwMjUgQ0ExAhAIT9wzT35FTtvDD4/5khg1MA0GCWCGSAFlAwQCAQUAoIHR
# MBoGCSqGSIb3DQEJAzENBgsqhkiG9w0BCRABBDAcBgkqhkiG9w0BCQUxDxcNMjcw
# MTAyMDEzNDA3WjArBgsqhkiG9w0BCRACDDEcMBowGDAWBBRR2avaA0lz2E9CZqyk
# gkjms2nEOTAvBgkqhkiG9w0BCQQxIgQgpR80/2g3ctKEhQBd07X7/iiN1RZs0BT2
# Qx2rinvU6rMwNwYLKoZIhvcNAQkQAi8xKDAmMCQwIgQgLaCdp/QTH5/nLbbF5unJ
# ZWdVrwQ/HqdCzA0hIOFB6/wwDQYJKoZIhvcNAQEBBQAEggIAUKrWaHWz4aHrbNy9
# 8nalVrswjaG8jtJ0NY/92bYsfP3UdvTp+vlgWih2ZILxObAFCsaXxa3yxIdS8OIP
# LancoIM+wIucoI8CmAVc793c617b6NLkD9pC+04CNuKrqDwLaF9kzwIx0eM26oL/
# FrXt5lRONuEbgYpxNdCyjO1XNXCtt4qJ10vFcaitjNpjcfkCrt+r0tQgJuLSCi/F
# 6nJWjB0WsfRXz9/eQREM+MEIvauYdT4GehykMEwSzkrZp8plY0KPNYiVUkdcT7Uv
# FFUIm5YDzQoD/T/H1aJCWq3Br0y1zSSLfufUYjZckO9rwWQXaM+8tnRoRb73aKmS
# uNNVh3Uu80gBmM83jPOBPM/UWub2UZYBh1DVecWDXQaVZ0suQ76spvOXYJwYV9Do
# PENKinWQioK2IB+H1IcXG2mavIVtWWkxf1HrAP1e2hA+J6OhG3SHIFj1Xc8CoPWU
# j2v17bn4BsUUQuJ62STfiOcTPAnIFtDJK2QDSMMIruDVLw+do9/KaACnZ/khq6D7
# IawQts3nD21UJw6gQokbbjHqnmBhfXmRSbDZZIi7MOCKViqIaGO/l8ukUcqp1Li0
# V1Xy79CKZgl3pmo0gKhzflFpJb0fORZWh/aDy99UraccAmHmtvHbUdFBGsYCyjZX
# KTyV8Zi1hXKVFnHgliKDiT0XYM8=
# SIG # End signature block
