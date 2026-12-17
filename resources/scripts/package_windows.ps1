$ErrorActionPreference = "Stop"

$WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
# SHA-256 of wintun-0.14.1.zip: matches the file from wintun.net and the value pinned by OpenConnect (https://gitlab.com/openconnect/openconnect/-/merge_requests/294, Makefile.am WINTUNSHA256).
$WINTUN_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

if (-not $env:SKIP_BUILD) {
    cargo build --release --locked --bin turbo-client-gui --bin turbo-client-daemon
}

if (-not $env:SKIP_WINTUN) {
    if ($WINTUN_SHA256 -notmatch '^[A-Fa-f0-9]{64}$') {
        throw "Wintun SHA-256 is not configured. Set WINTUN_SHA256 in resources/scripts/package_windows.ps1 to the official hash."
    }

    $zip = Join-Path $env:TEMP "wintun.zip"
    $dest = Join-Path $env:TEMP "wintun"

    Invoke-WebRequest -UseBasicParsing $WINTUN_URL -OutFile $zip
    $actualHash = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash
    if ($actualHash -ne $WINTUN_SHA256) {
        throw "Wintun SHA-256 mismatch: expected $WINTUN_SHA256, got $actualHash"
    }

    Expand-Archive $zip -DestinationPath $dest -Force
    Copy-Item (Join-Path $dest "wintun\bin\amd64\wintun.dll") -Destination target\release\wintun.dll
}
