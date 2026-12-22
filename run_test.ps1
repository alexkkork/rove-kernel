# Rove detached test runner: stomp -> kdmap -> capture proof + alive + ROVE_ONLINE into result.txt.
param([string]$mod = "SETUPAPI.dll")
$ErrorActionPreference = "Continue"
Set-Location D:\rove_work\inject
$R = "D:\rove_work\inject\result.txt"
Remove-Item C:\Windows\Temp\rove_krn.txt,C:\Windows\Temp\rove_stage.bin,$R -EA SilentlyContinue
"START $(Get-Date -Format HH:mm:ss)" | Out-File $R
$r = Get-Process RobloxPlayerBeta -EA SilentlyContinue | Select-Object -First 1
if (-not $r) { "ROBLOX_NOT_RUNNING"; "DONE" | Out-File $R -Append; exit }
"roblox pid=$($r.Id) MB=$([int]($r.WorkingSet64/1MB))" | Out-File $R -Append
(& .\rove_stomp.exe rove_win.dll $mod RobloxPlayerBeta.exe 2>&1 | Select-Object -Last 2) | Out-File $R -Append
(& .\kdmapper.exe rove_krn_v11.sys 2>&1 | Select-Object -Last 2) | Out-File $R -Append
Start-Sleep -Seconds 4
"--- PROOF ---" | Out-File $R -Append
Get-Content C:\Windows\Temp\rove_krn.txt -EA SilentlyContinue | Out-File $R -Append
$a = Get-Process RobloxPlayerBeta -EA SilentlyContinue | Select-Object -First 1
("alive=" + [bool]$a) | Out-File $R -Append
$log = Get-ChildItem "$env:LOCALAPPDATA\Roblox\logs\*.log" -EA SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($log) { ("ROVE:" + ((Select-String -Path $log.FullName -Pattern "ROVE_ONLINE" -EA SilentlyContinue | Select-Object -First 1).Line)) | Out-File $R -Append }
"DONE" | Out-File $R -Append
