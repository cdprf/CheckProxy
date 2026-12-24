@echo off
setlocal
cd /d "%~dp0"

set MSBuildEnableWorkloadResolver=false

echo Building self-contained single-file CheckProxy.exe (win-x64)...
dotnet publish "%~dp0CheckProxy.csproj" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o "%~dp0publish"

if errorlevel 1 (
    echo.
    echo [ERROR] Build failed!
    pause
    exit /b 1
)

echo.
echo [OK] Build succeeded: "%~dp0publish\CheckProxy.exe"
pause
