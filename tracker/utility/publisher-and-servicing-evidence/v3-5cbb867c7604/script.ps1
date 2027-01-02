#Requires -Version 4.0
# Read-only servicing progress and file publisher evidence. No configuration changes.
$ErrorActionPreference='Stop'
$os=Get-WmiObject Win32_OperatingSystem
Write-Host ('BootEvidence: '+([pscustomobject]@{utc=[DateTime]::UtcNow.ToString('o');bootUtc=$os.ConvertToDateTime($os.LastBootUpTime).ToUniversalTime().ToString('o');os=$os.Caption;build=$os.BuildNumber} | ConvertTo-Json -Compress))
$paths=@((Join-Path $env:windir 'Temp\cybercnsagent.exe'),(Join-Path $env:windir 'System32\drivers\wd\KslD.sys'))
$google=Join-Path (${env:ProgramFiles(x86)}) 'Google\GoogleUpdater'
if(Test-Path -LiteralPath $google){$paths+=@(Get-ChildItem -LiteralPath $google -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 8 | ForEach-Object {Join-Path $_.FullName 'updater.exe'})}
foreach($p in $paths) {
 if(-not(Test-Path -LiteralPath $p)){Write-Host ('FileEvidence: '+([pscustomobject]@{path=$p;exists=$false}|ConvertTo-Json -Compress));continue}
 try {
  $f=Get-Item -LiteralPath $p
  $sig=Get-AuthenticodeSignature -LiteralPath $p
  $h=Get-FileHash -LiteralPath $p -Algorithm SHA256
  $subject=$null
  if($sig.SignerCertificate){$subject=$sig.SignerCertificate.Subject}
  Write-Host ('FileEvidence: '+([pscustomobject]@{path=$p;exists=$true;length=$f.Length;modifiedUtc=$f.LastWriteTimeUtc.ToString('o');signatureStatus=[string]$sig.Status;signer=$subject;sha256=$h.Hash;fileVersion=$f.VersionInfo.FileVersion;company=$f.VersionInfo.CompanyName}|ConvertTo-Json -Compress))
 }catch{Write-Host ('FileEvidenceError: '+([pscustomobject]@{path=$p;errorType=$_.Exception.GetType().FullName}|ConvertTo-Json -Compress))}
}
$procs=@(Get-Process -Name TiWorker,TrustedInstaller,wusa,msiexec,powershell -ErrorAction SilentlyContinue | Select-Object ProcessName,Id,CPU,WorkingSet64)
Write-Host ('ServicingProcesses: '+(ConvertTo-Json -InputObject $procs -Compress))
$cbs=Join-Path $env:windir 'Logs\CBS\CBS.log'
if(Test-Path -LiteralPath $cbs){$f=Get-Item -LiteralPath $cbs;Write-Host ('CBSMetadata: '+([pscustomobject]@{length=$f.Length;modifiedUtc=$f.LastWriteTimeUtc.ToString('o')}|ConvertTo-Json -Compress))}
Write-Host ('RebootRegistryEvidence: '+([pscustomobject]@{cbsRebootPending=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending');wuRebootPending=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')}|ConvertTo-Json -Compress))

# Add bounded SecureLink file evidence from local user profiles; never read credentials.
$profiles=Join-Path $env:SystemDrive 'Users'
foreach($dir in @(Get-ChildItem -LiteralPath $profiles -Directory -ErrorAction SilentlyContinue | Select-Object -First 30)){
 $p=Join-Path $dir.FullName 'AppData\Local\SecureLink\SLinkSW\RssDSManager.exe'
 if(Test-Path -LiteralPath $p){
  $f=Get-Item -LiteralPath $p
  $sig=Get-AuthenticodeSignature -LiteralPath $p
  $subject=$null
  if($sig.SignerCertificate){$subject=$sig.SignerCertificate.Subject}
  Write-Host ('SecureLinkFileEvidence: '+([pscustomobject]@{path=$p;length=$f.Length;modifiedUtc=$f.LastWriteTimeUtc.ToString('o');signatureStatus=[string]$sig.Status;signer=$subject;sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash;fileVersion=$f.VersionInfo.FileVersion;company=$f.VersionInfo.CompanyName}|ConvertTo-Json -Compress))
 }
}
$cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Write-Host ('OSRevision: '+([pscustomobject]@{build=$cv.CurrentBuild;revision=$cv.UBR}|ConvertTo-Json -Compress))
$packageRoot='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
$stacks=@(Get-ChildItem -LiteralPath $packageRoot -ErrorAction SilentlyContinue | Where-Object {$_.PSChildName -like 'Package_for_ServicingStack*'} | Sort-Object PSChildName -Descending | Select-Object -First 8 | ForEach-Object {$v=Get-ItemProperty -LiteralPath $_.PSPath;[pscustomobject]@{name=$_.PSChildName;state=$v.CurrentState}})
Write-Host ('ServicingStackPackages: '+(ConvertTo-Json -InputObject $stacks -Compress))
$services=@(Get-WmiObject Win32_Service | Where-Object {$_.Name -in @('NTDS','DNS','Netlogon','DFSR','W3SVC','WAS','CertSvc','WinRM','MSSQLSERVER','MSExchangeIS','MSExchangeTransport','ADSync')} | Select-Object Name,State,StartMode,ExitCode)
Write-Host ('LocalServiceHealth: '+(ConvertTo-Json -InputObject $services -Compress))
$disk=Get-WmiObject Win32_LogicalDisk -Filter ("DeviceID='"+$env:SystemDrive+"'")
Write-Host ('SystemDisk: '+([pscustomobject]@{sizeBytes=$disk.Size;freeBytes=$disk.FreeSpace}|ConvertTo-Json -Compress))
$http=Get-WmiObject Win32_SystemDriver -Filter "Name='HTTP'"
Write-Host ('HTTPDriver: '+([pscustomobject]@{state=$http.State;startMode=$http.StartMode}|ConvertTo-Json -Compress))
Write-Host 'RESULT: READ-ONLY-EXTENDED-EVIDENCE'
# SIG # Begin signature block
# MIIfLwYJKoZIhvcNAQcCoIIfIDCCHxwCAQMxDTALBglghkgBZQMEAgEwewYKKwYB
# BAGCNwIBBKBtBGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCALATtzdXZvZx1a
# 5KZr8tiyyeSfyaYZB7jOZNzr359vpKCCBIQwggSAMIIC6KADAgECAhAS3SKuPo1H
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
# CisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCC50Ws0
# yVF596WwR61LB1OAZyXoDO4PlZfaUY87SNRzgjALBgkqhkiG9w0BAQEEggGAAhKz
# KzC7/aMGYKiMQuTi8ol8JDGGSgIF2e/HHxCeAyyOBM1WOlsYZiDSleapNRlzdxwg
# oVTejJb1FJQpOxxNIK0U49LfwvBgNhewR2D5h4W//YSntDaMh0ylizlHSscIO9wS
# 8UKDa8tliAAHnad55lgEs9lkOTusWK9ra3FguIzgFnAngNocgpsGv22ur+mz2FZV
# F5C3vD9L+HesmYtIPQ8LHKyOin30z3ZEFcpB8omd5H5PTw7JlvO/Hac4pzv4vvmC
# fOSbEmjbLcH2Aul661SvEZFOzbfbcmu0rPdXzR9QtIOCvffz32U3HzjZcqVqgjIQ
# kH/ABRYo0RxL29r121xwWGjMj1F2w4t8P5vkZvAUPL9DaBJ7pMLoK+Pqi7E3I2le
# c+uQrtBVbE4OsYwb+9WgjToy0xqfp4Xf+Otc15cHPcrAO2/GruQcHus4tt6rlo5s
# qyLdcK4VU9/fKzZCI6Gcb8aS6FUbyENvDoq7OiCfR1WJWMXPQ9IpR1fiRHUkoYIX
# gjCCF34GCisGAQQBgjcDAwExghduMIIXagYJKoZIhvcNAQcCoIIXWzCCF1cCAQMx
# DzANBglghkgBZQMEAgEFADCBggYLKoZIhvcNAQkQAQSgcwRxMG8CAQEGCWCGSAGG
# /WwHATAxMA0GCWCGSAFlAwQCAQUABCDYUH/TUZT2A+uv0hjH2+nM8noo1ntQB8Ni
# imzBOh++2QIQdS5zRdqdAovTznvX8gYOExgPMjAyNzAxMDIwMTU1MjNaAgkA/yBc
# srcRYDqgghM6MIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG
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
# GgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqGSIb3DQEJBTEPFw0yNzAx
# MDIwMTU1MjNaMCsGCyqGSIb3DQEJEAIMMRwwGjAYMBYEFFHZq9oDSXPYT0JmrKSC
# SOazacQ5MC8GCSqGSIb3DQEJBDEiBCCWG9uFbGuedE8n+VjT80nknoC6wJ2KLms3
# CVeO/GreqDA3BgsqhkiG9w0BCRACLzEoMCYwJDAiBCAtoJ2n9BMfn+cttsXm6cll
# Z1WvBD8ep0LMDSEg4UHr/DANBgkqhkiG9w0BAQEFAASCAgB/BB0GTr4ciSEspog6
# oWGv6PXPMcwlRdvfYqnJl4h2puVuEN2bxw0PpQCdwGTMtwoNSbrOxlVvO2RZRXWd
# wN2CaH606Lkt9klKMwlnLE717I9s4HZshyc5awe7Hlt9K/8uC8j0GfZ3b1exrS05
# wKaLOpabMc2I708D91LgqYiJnTIEahE0sm/3QwVlR5kMYR/mPOfeFMQ6w+DrYBTm
# PpPfj7Sz5gV+SzfanEz0woTLBjpWytR5klxBrVLxtHbqBbFb7RsajuDqDejRO5Rc
# 1uoy0fhqY+PnvPnP+3j3wBeikEwF6W5rAoGIjYJ55MCeL+fiowbLz3BO/QkMkhEG
# DtPiZzl/EBxbCoVK00eHqfAzT8Ec1DJqP3OLFbHst5HpuBy042dBcLgm9X52L5tX
# c8ABpRRK7+DpAgtAsHSEkRTdzGpy7sC4Vw9xUAM3b8TYgXIXOdaNHXcUt7VXfYS4
# M53nuXbVG+Ed3z3LWhHjyQLueujmZWLmEGkMMdRS7VXrCH0zWIPGRanWkIjPBbWo
# 0aDNNkgP7mBPBjxOMH0DjFeSM0ERuu2leG46KFGleqZP79ckGDTXnSL+xiOkZ9sd
# b/BolA9ixDjBr8Cnvonv3PRjfCIKBnNb7YSscC5qqdSZSBV9SvsxxBT+zkyKuq4k
# SNYwGSKccbZ9jSh8b/1C8CnG/w==
# SIG # End signature block
