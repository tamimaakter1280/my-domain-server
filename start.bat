@echo off
cd /d "%~dp0"
echo Starting My Domain Server (DNS on port 53, Web Portal on port 8080)...
node src/index.js
pause
