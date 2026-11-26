@echo off
call "%~dp0build_exe.bat" --onefile
exit /b %errorlevel%
