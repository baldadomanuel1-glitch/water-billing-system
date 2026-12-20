$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$databaseName = 'water_billing_system'
$appRole = 'hydroflow_app'
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$appPasswordBytes = New-Object byte[] 24
$rng.GetBytes($appPasswordBytes)
$rng.Dispose()
$appPassword = ([BitConverter]::ToString($appPasswordBytes)).Replace('-', '').ToLower()

$psql = $null
$pgBin = 'C:\Program Files\PostgreSQL\19\bin'
if (Test-Path (Join-Path $pgBin 'psql.exe')) {
    $psql = Join-Path $pgBin 'psql.exe'
} else {
    $psql = Get-Command psql.exe -ErrorAction SilentlyContinue
    if ($psql) { $psql = $psql.Source }
}
if (-not $psql) {
    throw 'PostgreSQL psql.exe was not found.'
}

$postgresPassword = $env:PGPASSWORD
if ([string]::IsNullOrWhiteSpace($postgresPassword)) {
    $securePassword = Read-Host 'Enter the PostgreSQL postgres password' -AsSecureString
    $passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
    try {
        $postgresPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($passwordPointer)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
    }
}

$env:PGPASSWORD = $postgresPassword
& $psql -U postgres -h localhost -d postgres -w -v ON_ERROR_STOP=1 -c "SELECT 1"
if ($LASTEXITCODE -ne 0) {
    throw 'PostgreSQL authentication failed.'
}

$databaseExists = & $psql -U postgres -h localhost -d postgres -w -tAc "SELECT 1 FROM pg_database WHERE datname='$databaseName'"
if ($databaseExists -notcontains '1') {
    & $psql -U postgres -h localhost -d postgres -w -v ON_ERROR_STOP=1 -c "CREATE DATABASE $databaseName"
}

$escapedAppPassword = $appPassword.Replace("'", "''")
$setupSql = @"
DO `$`$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$appRole') THEN
    CREATE ROLE $appRole LOGIN PASSWORD '$escapedAppPassword';
  ELSE
    ALTER ROLE $appRole LOGIN PASSWORD '$escapedAppPassword';
  END IF;
END
`$`$;
GRANT CONNECT ON DATABASE $databaseName TO $appRole;
GRANT USAGE ON SCHEMA public TO $appRole;
GRANT CREATE ON SCHEMA public TO $appRole;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO $appRole;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO $appRole;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO $appRole;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO $appRole;
"@

$sqlFile = [System.IO.Path]::GetTempFileName()
try {
    [System.IO.File]::WriteAllText($sqlFile, $setupSql)
    & $psql -U postgres -h localhost -d $databaseName -w -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) {
        throw 'Database role setup failed.'
    }
} finally {
    Remove-Item -LiteralPath $sqlFile -Force -ErrorAction SilentlyContinue
}

$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$jwtSecretBytes = New-Object byte[] 32
$rng.GetBytes($jwtSecretBytes)
$rng.Dispose()
$jwtSecret = ([BitConverter]::ToString($jwtSecretBytes)).Replace('-', '').ToLower()
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$adminPasswordBytes = New-Object byte[] 24
$checkerPasswordBytes = New-Object byte[] 24
$rng.GetBytes($adminPasswordBytes)
$rng.GetBytes($checkerPasswordBytes)
$rng.Dispose()
$adminPassword = ([Convert]::ToBase64String($adminPasswordBytes)).Replace('+','-').Replace('/','_').Replace('=','')
$checkerPassword = ([Convert]::ToBase64String($checkerPasswordBytes)).Replace('+','-').Replace('/','_').Replace('=','')
$envFile = @"
PORT=5000
JWT_SECRET=$jwtSecret
DATABASE_URL=postgresql://$appRole`:$appPassword@localhost:5432/$databaseName
ADMIN_EMAIL=admin@water.com
ADMIN_PASSWORD=$adminPassword
CHECKER_EMAIL=checker@water.com
CHECKER_PASSWORD=$checkerPassword
"@
[System.IO.File]::WriteAllText((Join-Path $projectRoot '.env'), $envFile)

Write-Host "PostgreSQL setup complete. Database: $databaseName"
