@echo off
pushd "%~dp0"
taskkill /FI "IMAGENAME eq breakpoint.exe" >NUL 2>&1
taskkill /FI "IMAGENAME eq contador.exe" >NUL 2>&1
echo Iniciando contador.exe...
start "" "builds\contador.exe"
timeout /t 1 /nobreak >NUL
echo Executando breakpoint...
go run ".\breakpoint\main.go" %*
if errorlevel 1 (
    echo Erro ao executar breakpoint
    popd
    pause
    exit /b 1
)
popd
