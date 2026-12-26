@echo off
cd /d "%~dp0"
python gen_icon.py
if errorlevel 1 exit /b 1
windres -i icon.rc -o icon.res -O coff
if errorlevel 1 exit /b 1
g++ -municode -mwindows -O2 -std=c++17 DiskCleaner.cpp icon.res -o ../DiskCleaner.exe -lcomctl32 -lshell32 -lshlwapi -ladvapi32
if errorlevel 1 exit /b 1
echo Build OK: ..\DiskCleaner.exe
