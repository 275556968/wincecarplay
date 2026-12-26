@echo off
cd /d "%~dp0"
python simulator.py
if errorlevel 1 pause
