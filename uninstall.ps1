# uninstall.ps1 - stop and remove the AegisMon driver. Run ELEVATED.
#
# AegisMon is a minifilter, so the clean stop is `fltmc unload`: it asks FltMgr
# to call the filter's unload callback, which is where the driver now tears
# itself down. `sc stop` reaches the same callback and is kept as a fallback.
foreach ($svc in @('AegisMon')) {
    sc.exe query $svc *> $null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[uninstall] unloading/removing $svc..."
        fltmc.exe unload $svc *> $null
        sc.exe stop   $svc *> $null
        sc.exe delete $svc *> $null
    }
}
Write-Host "[uninstall] done. (Test cert left in the store; remove via certmgr if desired.)"
