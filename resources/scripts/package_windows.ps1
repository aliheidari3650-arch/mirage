$ErrorActionPreference = "Stop"

$WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
# TODO(owner): Replace with the official SHA-256 of wintun-0.14.1.zip as
# published by the Wintun project. It cannot be verified offline from this
# repository, so the placeholder is deliberately invalid: downloads fail
# closed until a real 64-character hex digest is supplied here.
$WINTUN_SHA256 = "TODO_REPLACE_WITH_OFFICIAL_SHA256"

if (-not $env:SKIP_BUILD) {
    cargo build --release --bin mirage-client-gui --bin mirage-client-daemon
}

if (-not $env:SKIP_WINTUN) {
    if ($WINTUN_SHA256 -notmatch '^[A-Fa-f0-9]{64}$') {
        throw "Wintun SHA-256 is not configured. Set WINTUN_SHA256 in resources/scripts/package_windows.ps1 to the official hash."
    }

    $zip = Join-Path $env:TEMP "wintun.zip"
    $dest = Join-Path $env:TEMP "wintun"

    Invoke-WebRequest $WINTUN_URL -OutFile $zip
    $actualHash = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash
    if ($actualHash -ne $WINTUN_SHA256) {
        throw "Wintun SHA-256 mismatch: expected $WINTUN_SHA256, got $actualHash"
    }

    Expand-Archive $zip -DestinationPath $dest -Force
    Copy-Item (Join-Path $dest "wintun\bin\amd64\wintun.dll") -Destination target\release\wintun.dll
}
