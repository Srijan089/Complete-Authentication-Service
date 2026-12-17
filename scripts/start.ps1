# Run from PowerShell. Docker Desktop must have Linux containers enabled.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (-not (Test-Path -LiteralPath ".env")) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $key = New-Object byte[] 32
        $password = New-Object byte[] 32
        $rng.GetBytes($key)
        $rng.GetBytes($password)
        $settings = @(
            "JWT_SECRET=$([Convert]::ToBase64String($key))"
            "DB_PASSWORD=$([Convert]::ToBase64String($password))"
        )
        $settings | Set-Content -LiteralPath ".env" -Encoding Ascii
    } finally {
        $rng.Dispose()
    }
}
docker compose up --build
exit $LASTEXITCODE
