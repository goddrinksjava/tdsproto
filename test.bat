@echo off
setlocal
cd /d "%~dp0"
if not exist build mkdir build
cl /nologo /std:c11 /W4 /WX /Iinclude /Isrc src\*.c tests\test_main.c /Fe:build\test_tdsproto.exe
if errorlevel 1 exit /b 1
build\test_tdsproto.exe
if errorlevel 1 exit /b 1

rem Committed fuzz inputs, through the same harness libFuzzer runs.
cl /nologo /std:c11 /W4 /WX /Iinclude /Isrc src\*.c fuzz\fuzz_server.c tests\fuzz_replay.c /Fe:build\test_fuzz_replay.exe
if errorlevel 1 exit /b 1
for %%f in (fuzz\regress\*) do (
    if exist "%%f" build\test_fuzz_replay.exe "%%f"
    if errorlevel 1 exit /b 1
)
