# install.ps1 - trust the test cert and load the Aegis driver.
# Run from an ELEVATED PowerShell. Requires test signing ON:
#   bcdedit /set testsigning on   (then reboot)
#
# AegisMon is a minifilter, so it is not installed as a plain kernel service:
#   - service type is filesystem (2), not kernel (1), so FltMgr loads it;
#   - it declares an altitude in the registry, read during FltRegisterFilter, so
#     the key has to exist BEFORE the first start - missing it fails with
#     STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034).

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$sys  = Join-Path $root 'build\AegisMon.sys'
$cer  = Join-Path $root 'build\AegisTest.cer'
$svc  = 'AegisMon'

# 360000-389999 is the altitude range Microsoft allocates to "FSFilter Activity
# Monitor" - filters that observe rather than transform. A real product requests
# an assigned altitude; a test filter only has to avoid a collision.
$instance = 'AegisMon Instance'
$altitude = '370150'

if (-not (Test-Path $sys)) { throw "Driver not built: $sys (run build.cmd first)" }

# Warn if test signing is not enabled.
$ts = (bcdedit /enum '{current}' | Select-String 'testsigning\s+Yes')
if (-not $ts) {
    Write-Warning "Test signing does not appear to be ON. The driver will fail to load."
    Write-Warning "Run (elevated):  bcdedit /set testsigning on   then reboot."
}

Write-Host "[install] trusting test certificate in LocalMachine Root + TrustedPublisher..."
certutil -addstore -f Root           $cer | Out-Null
certutil -addstore -f TrustedPublisher $cer | Out-Null

# Recreate the service cleanly.
sc.exe query $svc *> $null
if ($LASTEXITCODE -eq 0) {
    Write-Host "[install] stopping/removing existing service..."
    fltmc.exe unload $svc *> $null      # minifilter unload; no-op if not loaded
    sc.exe stop   $svc *> $null
    sc.exe delete $svc *> $null
    Start-Sleep -Milliseconds 500
}

Write-Host "[install] creating minifilter service..."
# sc.exe spells SERVICE_FILE_SYSTEM_DRIVER "filesys", not "filesystem"; the
# wrong word fails with 1639. Group and DependOnService go to the registry
# below instead of here: "FSFilter Activity Monitor" contains spaces, and the
# quotes are gone by the time PowerShell hands the arguments to sc.exe -- also
# 1639.
sc.exe create $svc type= filesys start= demand binPath= "$sys" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc create failed ($LASTEXITCODE)" }

Write-Host "[install] writing load order + FltMgr dependency..."
$skey = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
New-ItemProperty -Path $skey -Name 'Group' -Value 'FSFilter Activity Monitor' `
    -PropertyType String -Force | Out-Null
New-ItemProperty -Path $skey -Name 'DependOnService' -Value @('FltMgr') `
    -PropertyType MultiString -Force | Out-Null

Write-Host "[install] writing instance/altitude registry..."
$key = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc\Instances"
New-Item -Path $key -Force | Out-Null
New-ItemProperty -Path $key -Name 'DefaultInstance' -Value $instance `
    -PropertyType String -Force | Out-Null
$ikey = Join-Path $key $instance
New-Item -Path $ikey -Force | Out-Null
New-ItemProperty -Path $ikey -Name 'Altitude' -Value $altitude `
    -PropertyType String -Force | Out-Null
New-ItemProperty -Path $ikey -Name 'Flags' -Value 0 `
    -PropertyType DWord -Force | Out-Null

Write-Host "[install] starting driver..."
sc.exe start $svc
if ($LASTEXITCODE -ne 0) {
    throw "sc start failed ($LASTEXITCODE). Check test signing and the System event log."
}

# If the filter attached, fltmc lists it - the quickest confirmation that
# registration and FltStartFiltering both succeeded.
Write-Host "[install] registered filters:"
fltmc.exe filters

Write-Host "[install] AegisMon loaded. Now run:  .\build\AegisAgent.exe"
