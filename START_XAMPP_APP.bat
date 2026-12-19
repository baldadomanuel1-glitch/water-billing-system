@echo off
setlocal
if not exist .env (
    echo Copy .env.example to .env and set DATABASE_URL before starting.
    pause
    exit /b 1
)
npm start
