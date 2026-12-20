@echo off
setlocal
if not exist .env (
    echo PostgreSQL is not configured. Starting local database setup...
    powershell -ExecutionPolicy Bypass -File ".\scripts\setup-local-postgres.ps1"
    if errorlevel 1 exit /b 1
)
npm start
