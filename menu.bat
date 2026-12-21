@echo off

if not exist "builds\mymsg.dll" (
    echo Compilando mymsg.dll...
    gcc -shared menu\dll\mymsg.c -o builds\mymsg.dll
    echo mymsg.dll compilado com sucesso.
)

go -C "%~dp0menu" run ./main.go
