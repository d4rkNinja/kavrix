param(
    [string]$TauriCliVersion = "2.13.0"
)

$ErrorActionPreference = "Stop"

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$desktop = Join-Path $root "desktop"
$desktopCargo = Join-Path $desktop "Cargo.toml"
$desktopTarget = Join-Path $desktop "target"
$createdCargoLink = $false
$createdTargetJunction = $false
$locationPushed = $false

function Remove-TargetJunction {
    param([string]$Path)

    if (Test-Path -LiteralPath $Path) {
        [System.IO.Directory]::Delete($Path)
    }
}

try {
    if (Test-Path -LiteralPath $desktopCargo) {
        throw "Refusing to overwrite existing desktop/Cargo.toml. The build bridge requires this path to be absent."
    }
    if (Test-Path -LiteralPath $desktopTarget) {
        throw "Refusing to overwrite existing desktop/target. The build bridge requires this path to be absent."
    }

    New-Item -ItemType HardLink -Path $desktopCargo -Target (Join-Path $root "Cargo.toml") | Out-Null
    $createdCargoLink = $true
    New-Item -ItemType Junction -Path $desktopTarget -Target (Join-Path $root "target") | Out-Null
    $createdTargetJunction = $true

    Push-Location $root
    $locationPushed = $true

    $npx = (Get-Command "npx.cmd" -ErrorAction Stop).Source
    & $npx --yes "@tauri-apps/cli@$TauriCliVersion" build `
        --ci `
        --no-sign `
        --features custom-protocol `
        --bundles nsis `
        -- `
        --manifest-path ../Cargo.toml

    if ($LASTEXITCODE -ne 0) {
        throw "Tauri Windows desktop build failed with exit code $LASTEXITCODE."
    }

    Write-Output "Built unsigned local Windows desktop bundle under target/release/bundle/nsis/."
}
finally {
    if ($locationPushed) {
        Pop-Location
    }
    if ($createdTargetJunction) {
        Remove-TargetJunction -Path $desktopTarget
    }
    if ($createdCargoLink -and (Test-Path -LiteralPath $desktopCargo)) {
        Remove-Item -LiteralPath $desktopCargo -Force
    }
}
