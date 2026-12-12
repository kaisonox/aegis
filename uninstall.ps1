# uninstall.ps1 - stop and remove the AegisMon driver. Run ELEVATED.
#
# Unloading is refused while AegisAgent has the event ring mapped - stop it
# first.
#
# AegisMon is a minifilter, so the clean stop is `fltmc unload`: it asks FltMgr to
# call the filter unload callback, which is where the driver tears itself down.
# `sc stop` reaches the same callback and is kept as a fallback.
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
