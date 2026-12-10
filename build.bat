@echo off
setlocal EnableExtensions DisableDelayedExpansion

rem ============================================================================
rem  MPVersionInfo - build script (MSYS2)
rem
rem  Builds MPVersionInfo.dll, the plugin for Far Manager 3:
rem
rem      x86\MPVersionInfo.dll    32 bit, any 32 bit CPU (i386 instructions only)
rem      x64\MPVersionInfo.dll    64 bit, any x64 CPU (plain x86-64 instructions)
rem
rem  The language file src\MPVersionInfo_en.lng is copied next to each DLL.
rem
rem  Usage:   build.bat [x86] [x64] [all] [mingw32] [mingw64] [ucrt64] [clang64]
rem
rem      build.bat                  both DLLs: x86 with mingw32, x64 with clang64
rem      build.bat x86              only the 32 bit DLL (toolchain mingw32)
rem      build.bat x64              only the 64 bit DLL (toolchain clang64)
rem      build.bat ucrt64           only the 64 bit DLL, built with the UCRT64 toolchain
rem      build.bat mingw32 mingw64  both DLLs, the 64 bit one with the MINGW64 toolchain
rem
rem  Toolchains (MSYS2 environments):
rem      32 bit:  mingw32
rem      64 bit:  mingw64, ucrt64, clang64
rem  The defaults are set by the two variables below; the command line wins.
rem
rem  Variables that can be set before running the script:
rem      MSYS2_ROOT   folder of MSYS2 (default C:\msys64)
rem      MINFAR       minimum build of Far Manager that the plugin accepts
rem                   (default: the build of the Plugin SDK in the folder common)
rem ============================================================================

rem ---- defaults: change them here to change the toolchain used by default
set "TC86=mingw32"
set "TC64=clang64"

cd /d "%~dp0"

set "DO86="
set "DO64="

:parse
if "%~1"=="" goto parsed
set "ARG=%~1"
shift
if /i "%ARG%"=="x86"     goto arg_x86
if /i "%ARG%"=="x64"     goto arg_x64
if /i "%ARG%"=="all"     goto arg_all
if /i "%ARG%"=="mingw32" goto arg_mingw32
if /i "%ARG%"=="mingw64" goto arg_mingw64
if /i "%ARG%"=="ucrt64"  goto arg_ucrt64
if /i "%ARG%"=="clang64" goto arg_clang64
if /i "%ARG%"=="help"    goto usage
if "%ARG%"=="/?"         goto usage
if "%ARG%"=="-h"         goto usage
if "%ARG%"=="--help"     goto usage
echo ERROR: unknown argument "%ARG%".
echo.
goto usage_error

:arg_x86
set "DO86=1"
goto parse
:arg_x64
set "DO64=1"
goto parse
:arg_all
set "DO86=1"
set "DO64=1"
goto parse
:arg_mingw32
set "DO86=1"
set "TC86=mingw32"
goto parse
:arg_mingw64
set "DO64=1"
set "TC64=mingw64"
goto parse
:arg_ucrt64
set "DO64=1"
set "TC64=ucrt64"
goto parse
:arg_clang64
set "DO64=1"
set "TC64=clang64"
goto parse

:parsed
rem nothing chosen: both DLLs
if defined DO86 goto choice_done
if defined DO64 goto choice_done
set "DO86=1"
set "DO64=1"
:choice_done

rem ---- the toolchain variables must hold a valid toolchain (they can be edited above)
if /i "%TC86%"=="mingw32" goto tc86_ok
echo ERROR: "%TC86%" is not a toolchain for the 32 bit DLL. The only one is: mingw32
exit /b 1
:tc86_ok
if /i "%TC64%"=="mingw64" goto tc64_ok
if /i "%TC64%"=="ucrt64"  goto tc64_ok
if /i "%TC64%"=="clang64" goto tc64_ok
echo ERROR: "%TC64%" is not a toolchain for the 64 bit DLL. Choose one of: mingw64 ucrt64 clang64
exit /b 1
:tc64_ok

rem ---- MSYS2
if not defined MSYS2_ROOT set "MSYS2_ROOT=C:\msys64"
if exist "%MSYS2_ROOT%\usr\bin\pacman.exe" goto msys2_ok
echo ERROR: MSYS2 was not found in "%MSYS2_ROOT%".
echo.
echo   Download and install MSYS2 from:   https://www.msys2.org/
echo   The installer proposes the folder C:\msys64. If MSYS2 is in another folder,
echo   set the variable MSYS2_ROOT to it before running this script, for example:
echo.
echo       set MSYS2_ROOT=D:\msys64
echo.
echo   Then install the toolchains that this script needs (it tells you how).
exit /b 1
:msys2_ok

rem ---- the compiler options that are the same for every DLL
set "CFLAGS=-DUNICODE -D_UNICODE -Isrc -Icommon -Os -Wall -Wextra -fno-exceptions -fno-rtti -fno-ident -ffunction-sections -fdata-sections -fno-stack-protector -fno-threadsafe-statics"
if defined MINFAR set "CFLAGS=%CFLAGS% -DPLUGIN_MIN_FAR_BUILD=%MINFAR%"

set "RC=0"
if defined DO86 call :build x86 %TC86% || set "RC=1"
if defined DO64 call :build x64 %TC64% || set "RC=1"

rem the folder obj is removed when it is empty
if exist obj rmdir obj 2>nul

echo.
if "%RC%"=="0" goto finished_ok
echo Finished with errors.
exit /b 1
:finished_ok
echo Done.
exit /b 0

rem ============================================================================
:build
rem  %1 = x86 or x64,  %2 = toolchain (mingw32, mingw64, ucrt64 or clang64)
rem ============================================================================
setlocal
set "ARCH=%~1"
set "TC=%~2"
set "TCDIR=%MSYS2_ROOT%\%TC%"
set "KEEPOBJ="

set "KIND=gcc"
set "CXX=g++.exe"
if /i "%TC%"=="mingw32" set "PKG=mingw-w64-i686-toolchain"
if /i "%TC%"=="mingw64" set "PKG=mingw-w64-x86_64-toolchain"
if /i "%TC%"=="ucrt64"  set "PKG=mingw-w64-ucrt-x86_64-toolchain"
if /i "%TC%"=="clang64" set "KIND=clang"
if /i "%TC%"=="clang64" set "CXX=clang++.exe"
if /i "%TC%"=="clang64" set "PKG=mingw-w64-clang-x86_64-toolchain"

echo.
echo ===== %ARCH%: toolchain %TC% =====

rem ---- is the toolchain installed?
if exist "%TCDIR%\bin\%CXX%" goto tc_found
echo ERROR: the toolchain "%TC%" is not installed: "%TCDIR%\bin\%CXX%" does not exist.
echo.
echo   Install it with this command, in an MSYS2 shell (MSYS2 MSYS in the Start menu):
echo.
echo       pacman -S --needed %PKG%
echo.
echo   Then run build.bat again.
endlocal & exit /b 1
:tc_found

rem ---- the resource compiler (windres, or llvm-windres in the clang toolchain)
set "WINDRES="
if exist "%TCDIR%\bin\windres.exe" set "WINDRES=windres"
if not defined WINDRES if exist "%TCDIR%\bin\llvm-windres.exe" set "WINDRES=llvm-windres"
if defined WINDRES goto rc_found
echo ERROR: the resource compiler (windres.exe or llvm-windres.exe) is missing in "%TCDIR%\bin".
echo.
echo   It is part of the toolchain. Install it with this command, in an MSYS2 shell:
echo.
echo       pacman -S --needed %PKG%
echo.
endlocal & exit /b 1
:rc_found

rem ---- the options that make the DLL run on any CPU of its kind
set "ARCHFLAGS=-m64 -march=x86-64 -mtune=generic"
if /i "%ARCH%"=="x86" set "ARCHFLAGS=-m32 -march=i386 -mtune=generic -fno-asynchronous-unwind-tables -fno-unwind-tables"
set "LINKFLAGS=-static-libgcc"
if /i "%KIND%"=="clang" set "LINKFLAGS=-fuse-ld=lld -nostdlib++"

set "PATH=%TCDIR%\bin;%PATH%"

if not exist "%ARCH%" mkdir "%ARCH%"
if not exist obj mkdir obj
if not exist "obj\%ARCH%" mkdir "obj\%ARCH%"
if exist "%ARCH%\MPVersionInfo.dll" del /q "%ARCH%\MPVersionInfo.dll"

echo [%ARCH%] resources...
%WINDRES% -I src -I common -DRC_INVOKED -O coff src\MPVersionInfo.rc obj\%ARCH%\res.o
if errorlevel 1 goto build_fail

echo [%ARCH%] compiling and linking...
%CXX% %CFLAGS% %ARCHFLAGS% -shared -nostartfiles %LINKFLAGS% -s -Wl,--gc-sections -Wl,--kill-at -Wl,--enable-stdcall-fixup -o "%ARCH%\MPVersionInfo.dll" src\MPVersionInfo.cpp obj\%ARCH%\res.o src\MPVersionInfo.def -lversion -luser32 -lkernel32 -lwintrust -lcrypt32 -lbcrypt
if errorlevel 1 goto build_fail
if not exist "%ARCH%\MPVersionInfo.dll" goto build_fail

copy /y "src\MPVersionInfo_en.lng" "%ARCH%\" >nul
if errorlevel 1 goto build_fail

call :verify

if defined KEEPOBJ goto build_keep
rmdir /s /q "obj\%ARCH%" 2>nul
:build_keep

for %%F in ("%ARCH%\MPVersionInfo.dll") do echo [%ARCH%] OK: %%~fF, %%~zF bytes
endlocal & exit /b 0

:build_fail
echo [%ARCH%] BUILD FAILED.
endlocal & exit /b 1

rem ============================================================================
:verify
rem  Checks the DLL (it never stops the build, it only warns):
rem    - it must not need a C runtime library
rem    - it must contain only the instructions of the baseline CPU
rem  A check is reported as passed only if it was really done: the exit code of objdump
rem  is tested, and its output must be a real dump of the DLL. A program that fails, or
rem  that writes nothing, must not look like a DLL without problems.
rem ============================================================================
set "OBJDUMP="
if exist "%TCDIR%\bin\objdump.exe" set "OBJDUMP=objdump"
if not defined OBJDUMP if exist "%TCDIR%\bin\llvm-objdump.exe" set "OBJDUMP=llvm-objdump"
if defined OBJDUMP goto verify_run
echo [%ARCH%] note: objdump was not found, so the checks of the DLL were skipped.
exit /b 0

:verify_run
"%OBJDUMP%" -p "%ARCH%\MPVersionInfo.dll" > "obj\%ARCH%\imports.txt" 2>nul
if %errorlevel% neq 0 goto verify_failed
findstr /i /c:"DLL Name:" "obj\%ARCH%\imports.txt" >nul
if errorlevel 1 goto verify_failed
findstr /i /c:"msvcrt" /c:"ucrtbase" /c:"api-ms-win-crt" /c:"libgcc" /c:"libstdc++" /c:"libc++" /c:"libwinpthread" /c:"libunwind" "obj\%ARCH%\imports.txt" >nul
if errorlevel 2 goto verify_failed
if errorlevel 1 goto verify_runtime_ok
echo [%ARCH%] WARNING: the DLL needs a C runtime library; see obj\%ARCH%\imports.txt
set "KEEPOBJ=1"
goto verify_cpu
:verify_runtime_ok
echo [%ARCH%] check: no C runtime library is needed.

:verify_cpu
"%OBJDUMP%" -d --no-show-raw-insn "%ARCH%\MPVersionInfo.dll" > "obj\%ARCH%\dis.txt" 2>nul
if %errorlevel% neq 0 goto verify_failed
findstr /i /c:"Disassembly of section" "obj\%ARCH%\dis.txt" >nul
if errorlevel 1 goto verify_failed
if /i "%ARCH%"=="x86" goto verify_cpu_x86

rem ---- x64: nothing newer than the baseline of x86-64 (SSE2 is part of it)
findstr /r /c:":.v[a-z]" /c:".ymm" /c:".zmm" /c:":.popcnt" /c:":.lzcnt" /c:":.tzcnt" /c:":.movbe" /c:".cmpxchg16b" /c:":.pshufb" /c:":.pclmul" /c:":.crc32" /c:":.aes" /c:":.pblend" /c:":.blendv" /c:":.ptest" /c:":.pminud" /c:":.pmaxud" /c:":.pminsd" /c:":.pmaxsd" /c:":.pminuw" /c:":.pmaxuw" /c:":.pminsb" /c:":.pmaxsb" /c:":.pmulld" /c:":.pmovzx" /c:":.pmovsx" /c:":.palignr" /c:":.phadd" /c:":.phsub" /c:":.pabs" /c:":.psign" /c:":.haddp" /c:":.hsubp" /c:":.lddqu" /c:":.movddup" /c:":.movshdup" /c:":.movsldup" /c:":.dpp" /c:":.round[ps][sd]" /c:":.insertps" /c:":.extractps" /c:":.pextr[bdq]" /c:":.pinsr[bdq]" /c:":.pcmpeqq" /c:":.pcmpgtq" /c:":.pcmpestr" /c:":.pcmpistr" /c:":.packusdw" /c:":.movntdqa" /c:":.bextr" /c:":.blsi" /c:":.blsr" /c:":.blsmsk" /c:":.bzhi" /c:":.pdep" /c:":.pext[^r]" /c:":.rorx" /c:":.sarx" /c:":.shlx" /c:":.shrx" /c:":.mulx" /c:":.adcx" /c:":.adox" /c:":.andn[^p]" "obj\%ARCH%\dis.txt" > "obj\%ARCH%\cpu.txt"
if errorlevel 2 goto verify_failed
if errorlevel 1 goto verify_cpu_ok
echo [%ARCH%] WARNING: instructions that are not in the baseline x86-64 were found; see obj\%ARCH%\cpu.txt
set "KEEPOBJ=1"
exit /b 0
:verify_cpu_ok
echo [%ARCH%] check: only baseline x86-64 instructions, it runs on any x64 CPU.
exit /b 0

:verify_cpu_x86
rem ---- x86: nothing newer than the i386 (no CMOV, SSE, MMX, CPUID, BSWAP, CMPXCHG ...)
findstr /r /c:".cmov" /c:".cmpxchg" /c:".xadd" /c:":.bswap" /c:":.cpuid" /c:":.rdtsc" /c:":.movbe" /c:":.popcnt" /c:":.lzcnt" /c:":.tzcnt" /c:".nopw" /c:".nopl" /c:":.emms" /c:":.fxsave" /c:":.endbr" /c:".xmm" /c:".%%mm" "obj\%ARCH%\dis.txt" > "obj\%ARCH%\cpu.txt"
if errorlevel 2 goto verify_failed
if errorlevel 1 goto verify_cpu86_ok
echo [%ARCH%] WARNING: instructions that are not in the i386 were found; see obj\%ARCH%\cpu.txt
set "KEEPOBJ=1"
goto verify_fpu
:verify_cpu86_ok
echo [%ARCH%] check: only i386 instructions, it runs on any 32 bit CPU.
:verify_fpu
findstr /r /c:":.f[a-z]" "obj\%ARCH%\dis.txt" >nul
if errorlevel 2 goto verify_failed
if errorlevel 1 goto verify_fpu_none
echo [%ARCH%] note: the DLL has floating point instructions, so it needs a FPU.
exit /b 0
:verify_fpu_none
echo [%ARCH%] check: no floating point code, so no FPU is needed.
exit /b 0

:verify_failed
echo [%ARCH%] WARNING: the checks of the DLL could not be done: %OBJDUMP% failed, or its output
echo [%ARCH%]          is not a dump of the DLL. The DLL was NOT checked for C runtime libraries
echo [%ARCH%]          and for CPU instructions; the diagnostic files are in obj\%ARCH%.
set "KEEPOBJ=1"
exit /b 0

rem ============================================================================
:usage
echo MPVersionInfo - build script, MSYS2 toolchains.
echo.
echo Usage:  build.bat [x86] [x64] [all] [mingw32] [mingw64] [ucrt64] [clang64]
echo.
echo   Without arguments it builds the 32 bit DLL with mingw32 and the 64 bit DLL with
echo   clang64. The DLLs and the language file go to the folders x86 and x64.
echo.
echo   x86 / x64 / all     what to build
echo   mingw32             toolchain for the 32 bit DLL (the only one)
echo   mingw64 ucrt64 clang64   toolchain for the 64 bit DLL (default clang64)
echo.
echo   A toolchain name builds the DLL of its kind: "build.bat ucrt64" builds only the
echo   64 bit DLL, with the UCRT64 toolchain. The defaults are in the first lines of this
echo   file.
echo.
echo   MSYS2 is needed: https://www.msys2.org/   (folder C:\msys64, or set MSYS2_ROOT)
echo   The toolchains are installed with pacman, in an MSYS2 shell:
echo       pacman -S --needed mingw-w64-i686-toolchain           mingw32
echo       pacman -S --needed mingw-w64-x86_64-toolchain         mingw64
echo       pacman -S --needed mingw-w64-ucrt-x86_64-toolchain    ucrt64
echo       pacman -S --needed mingw-w64-clang-x86_64-toolchain   clang64
exit /b 0

:usage_error
echo Run  build.bat help  to see how to use it.
exit /b 1
