@echo off
rem ===========================================================================
rem  Aegis build script - compiles the kernel driver (AegisMon.sys) and the
rem  user-mode agent (AegisAgent.exe), then test-signs the driver.
rem  Run from a normal cmd prompt; it sets up the MSVC env itself.
rem ===========================================================================
setlocal enabledelayedexpansion

set "KIT=C:\Program Files (x86)\Windows Kits\10"
set "ROOT=%~dp0"
set "OUT=%ROOT%build"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"

rem ---- locate the MSVC environment ---------------------------------------------
rem  vswhere ships with every Visual Studio installer. Both the year and the
rem  edition appear in the install path, so a hardcoded one works on one machine.
set "VS="
rem  Both references use !VSWHERE! rather than %VSWHERE%: the path contains
rem  "(x86)", and %-expansion happens while cmd is still parsing this block, so
rem  that closing paren would end the block early.
if exist "!VSWHERE!" (
    for /f "usebackq delims=" %%i in (`"!VSWHERE!" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
)
if not defined VS (
    rem  Fallback for an install vswhere cannot see: newest year, best edition.
    for /f "delims=" %%r in ('dir /b /ad /o-n "%ProgramFiles%\Microsoft Visual Studio" 2^>nul') do (
        for %%e in (Enterprise Professional Community BuildTools) do (
            if not defined VS if exist "%ProgramFiles%\Microsoft Visual Studio\%%r\%%e\VC\Auxiliary\Build\vcvars64.bat" set "VS=%ProgramFiles%\Microsoft Visual Studio\%%r\%%e"
        )
    )
)
if not defined VS (echo [build] no Visual Studio with the C++ x64 toolset found & goto :err)
echo [build] using Visual Studio at "%VS%"

call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul || (echo [build] vcvars64 failed & goto :err)

rem ---- resolve the WDK version --------------------------------------------------
rem  Pick the newest kit that has what a minifilter needs: km\fltKernel.h and a
rem  matching fltMgr.lib. The WDK is versioned independently of the SDK, and an
rem  SDK-only kit version has no km directory at all.
set "WDKVER="
for /f "delims=" %%v in ('dir /b /ad /o-n "%KIT%\Include" 2^>nul') do (
    if not defined WDKVER if exist "%KIT%\Include\%%v\km\fltKernel.h" if exist "%KIT%\Lib\%%v\km\x64\fltMgr.lib" set "WDKVER=%%v"
)
if not defined WDKVER (
    echo [build] no WDK under "%KIT%" has both km\fltKernel.h and km\x64\fltMgr.lib.
    echo [build] install the Windows Driver Kit matching your Windows SDK.
    goto :err
)
echo [build] using WDK %WDKVER%

set "INCKM=%KIT%\Include\%WDKVER%\km"
set "INCCRT=%KIT%\Include\%WDKVER%\km\crt"
set "INCSHARED=%KIT%\Include\%WDKVER%\shared"
set "LIBKM=%KIT%\Lib\%WDKVER%\km\x64"

rem  signtool lives under bin\, versioned on its own schedule: take the newest.
set "TOOLS="
for /f "delims=" %%v in ('dir /b /ad /o-n "%KIT%\bin" 2^>nul') do (
    if not defined TOOLS if exist "%KIT%\bin\%%v\x64\signtool.exe" set "TOOLS=%KIT%\bin\%%v\x64"
)
if not defined TOOLS (echo [build] signtool.exe not found under "%KIT%\bin" & goto :err)

if not exist "%OUT%" mkdir "%OUT%"

rem ---- driver: compile every .c under driver\core and driver\modules ----------
echo [build] compiling driver...
set "DRVINC=/I"%ROOT%common" /I"%ROOT%driver\core" /I"%ROOT%driver\modules" /I"%INCKM%" /I"%INCCRT%" /I"%INCSHARED%""
set "DRVOBJS="
for %%f in ("%ROOT%driver\core\*.c" "%ROOT%driver\modules\*.c") do (
    rem wdmsec.lib is /GS-protected, so compile the driver with stack cookies too.
    cl /nologo /c /kernel /GS /W4 /Zi /Oi /D_WIN64 /D_AMD64_ /DNDEBUG ^
       %DRVINC% /Fo"%OUT%\%%~nf.obj" /Fd"%OUT%\AegisMon.pdb" "%%f" ^
       || (echo [build] driver compile failed: %%~nxf & goto :err)
    set "DRVOBJS=!DRVOBJS! "%OUT%\%%~nf.obj""
)

echo [build] linking driver...
rem GsDriverEntry initializes the kernel security cookie before our DriverEntry;
rem BufferOverflowFastFailK.lib supplies that wrapper and the /GS runtime.
rem fltMgr.lib supplies the FltXxx entry points FileMon calls.
rem fwpkclnt.lib supplies the FwpsXxx/FwpmXxx entry points NetMon calls, and
rem uuid.lib the FWPM_LAYER_* GUIDs it names them by.
link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:GsDriverEntry ^
   /NODEFAULTLIB /INTEGRITYCHECK /DEBUG /MACHINE:X64 ^
   /LIBPATH:"%LIBKM%" /OUT:"%OUT%\AegisMon.sys" ^
   !DRVOBJS! ntoskrnl.lib hal.lib wdmsec.lib fltMgr.lib fwpkclnt.lib uuid.lib BufferOverflowFastFailK.lib ^
   || (echo [build] driver link failed & goto :err)

rem ---- agent: compile every .c under agent ------------------------------------
echo [build] compiling agent...
cl /nologo /W4 /Zi /I"%ROOT%common" /I"%ROOT%agent" ^
   /Fe"%OUT%\AegisAgent.exe" /Fo"%OUT%\\" /Fd"%OUT%\AegisAgent.pdb" ^
   "%ROOT%agent\Agent.c" || (echo [build] agent compile failed & goto :err)

rem ---- test cert + signing -----------------------------------------------------
rem  Ensure exactly one code-signing cert (CN=AegisTestCert) in CurrentUser\My,
rem  export the matching public .cer, and sign by its exact thumbprint so the
rem  signing cert always matches the cert install.ps1 trusts (no /n ambiguity).
echo [build] ensuring test certificate...
for /f "usebackq delims=" %%T in (`powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$c = Get-ChildItem Cert:\CurrentUser\My | ? Subject -eq 'CN=AegisTestCert' | Select -First 1;" ^
  "if (-not $c) { $c = New-SelfSignedCertificate -Subject 'CN=AegisTestCert' -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(10) };" ^
  "Export-Certificate -Cert $c -FilePath '%OUT%\AegisTest.cer' -Force | Out-Null;" ^
  "$c.Thumbprint"`) do set "THUMB=%%T"
if not defined THUMB (echo [build] certificate step failed & goto :err)

echo [build] test-signing driver (thumbprint %THUMB%)...
"%TOOLS%\signtool.exe" sign /fd sha256 /sha1 %THUMB% ^
    "%OUT%\AegisMon.sys" || (echo [build] signtool failed & goto :err)

echo.
echo [build] SUCCESS
echo        driver : %OUT%\AegisMon.sys
echo        agent  : %OUT%\AegisAgent.exe
echo        cert   : %OUT%\AegisTest.cer
echo.
echo Next: run install.ps1 as Administrator to trust the cert and load the driver.
endlocal & exit /b 0

:err
echo [build] FAILED
endlocal & exit /b 1
