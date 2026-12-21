@echo off
pushd "%~dp0"
echo Executando decrementador...
go run ".\decrementador-builder\main.go"
if errorlevel 1 (
    echo Erro ao executar decrementador
    popd
    pause
    exit /b 1
)
echo Execucao concluida
popd
