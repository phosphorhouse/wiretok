@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
set "WT_STOP_NO_PAUSE="
if /i "%~1"=="--no-pause" set "WT_STOP_NO_PAUSE=1"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ErrorActionPreference='SilentlyContinue';" ^
  "try { Invoke-RestMethod -Uri 'http://127.0.0.1:19840/api/tee/stop' -Method Post -ContentType 'application/json' -Body '{}' -TimeoutSec 2 | Out-Null } catch {};" ^
  "$selfPid = $PID;" ^
  "$desktop = @(Get-CimInstance Win32_Process -Filter \"Name='wiretok.exe'\" | Where-Object { $_.ProcessId -ne $selfPid });" ^
  "foreach ($p in $desktop) { Stop-Process -Id $p.ProcessId -Force };" ^
  "$nodeProcs = @(Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | Where-Object { $_.ProcessId -ne $selfPid -and ($_.CommandLine -like '*src*server*server.mjs*' -or $_.CommandLine -like '*bin*wiretok.mjs*web*') });" ^
  "$standalone = @($nodeProcs | Where-Object { $_.CommandLine -notlike '*--sidecar*' });" ^
  "$sidecars = @($nodeProcs | Where-Object { $_.CommandLine -like '*--sidecar*' });" ^
  "foreach ($p in $standalone) { Stop-Process -Id $p.ProcessId -Force };" ^
  "if ($desktop.Count -gt 0) { Write-Host ('[Wiretok] Masaustu uygulamasi durduruldu (PID: ' + ($desktop.ProcessId -join ', ') + ').') };" ^
  "if ($standalone.Count -gt 0) { Write-Host ('[Wiretok] Tekil web sunucusu durduruldu (PID: ' + ($standalone.ProcessId -join ', ') + ').') };" ^
  "if ($desktop.Count -eq 0 -and $standalone.Count -eq 0) { Write-Host '[Wiretok] Calisan masaustu veya tekil web sunucusu yok.' };" ^
  "if ($sidecars.Count -gt 0) { Write-Host '[Not] Antigravity acik oldugu surece sag panel (Sidecar) eklentisi otomatik yeniden baslatilir. Izlemeyi duraklatmak icin panelden Duraklat tusunu kullanabilirsiniz.' }"

if not defined WT_STOP_NO_PAUSE pause
exit /b 0
