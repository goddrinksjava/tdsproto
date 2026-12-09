@echo off
setlocal
cd /d "%~dp0"
if not exist build mkdir build
cl /nologo /std:c11 /W4 /WX /Iinclude /Isrc /c src\*.c /Fo:build\
if errorlevel 1 exit /b 1
lib /nologo /OUT:build\tdsproto.lib build\*.obj
if errorlevel 1 exit /b 1
echo built build\tdsproto.lib
