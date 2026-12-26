@echo off
chcp 65001 >nul
setlocal
REM Endfield (zmd) IL2CPP v29 metadata one-click restore launcher
REM Usage:
REM   zmd_metadata_restore.bat            -> restore metadata only (default out: D:\test\zmd-re\restore_out)
REM   zmd_metadata_restore.bat --dumper   -> restore metadata + auto CR/MR + Il2CppDumper + TVM filter
REM All arguments are forwarded to python script. Game directory is strictly read-only.

set "SCRIPT_DIR=%~dp0"
set "PYEXE=python"
where python >nul 2>nul
if errorlevel 1 (
    set "PYEXE=py -3"
)

%PYEXE% "%SCRIPT_DIR%zmd_metadata_restore.py" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [zmd_metadata_restore] Failed with exit code %RC%
)

endlocal & exit /b %RC%
