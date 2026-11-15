<#
.SYNOPSIS
  Builds a PrintBridge installer for one client. Give it the ERP's URL.

.DESCRIPTION
      .\build.ps1 https://erp.acme.com

  That is the whole job. You get printbridge-setup-erp.acme.com.exe; send it
  to the client, they double-click it on each PC, and printing works.

  No certificate files, no server access, nothing to copy. The installer
  tells PrintBridge which ERP address to trust, and PrintBridge trusts pages
  the browser reports as coming from that address. A different website cannot
  pretend to be the ERP, because the browser - not the page - reports where a
  page came from.

  What the URL decides for you:
    http://localhost:8080       nothing extra; installs silently
    http://192.168.1.50:8080    also allows the browser to reach PrintBridge;
                                installs silently
    https://erp.acme.com        also sets up secure local printing; Windows
                                asks to confirm ONE certificate during install

.PARAMETER Url
  Where the client's staff open the ERP. Copy it from their browser's address
  bar; anything after the host name is ignored.

.EXAMPLE
  .\build.ps1 https://erp.acme.com

.EXAMPLE
  .\build.ps1 http://192.168.1.50:8080
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string] $Url,
    # Optional check only: the version is the agent's own (BuildVersion in
    # agent\internal\agent\handlers.go) and a different one stops the build.
    [string] $Version,
    [string] $OutDir,
    # Optional: pin a certificate as well as (or instead of) trusting the URL.
    [string] $CertFile,
    # Open a File Explorer window with the new installer selected.
    [switch] $Open,
    # One Windows installer for every Wholeops client: printbridge-setup.exe,
    # the file the ERP serves from Print setup. The agent trusts
    # https://*.wholeops.in by itself and asks once about any other address.
    [switch] $Universal,
    # The code-signing settings (see "Code signing" below). Default:
    # %USERPROFILE%\.printbridge\codesign.json; without it the build is unsigned.
    [string] $CodeSign
)

$ErrorActionPreference = "Stop"

function Step($m) { Write-Host "`n==> $m" -ForegroundColor Cyan }
function Fail($m) { Write-Host "`nERROR: $m" -ForegroundColor Red; exit 1 }

$repo  = Split-Path $PSScriptRoot -Parent

# Defaulted HERE, not in param(): Windows PowerShell 5.1 - which a
# double-clicked .cmd uses - leaves $PSScriptRoot EMPTY inside a parameter
# default, so the output folder came out blank and every build failed with
# "Cannot bind argument to parameter Path". PowerShell 7 hides the bug.
if (-not $OutDir) { $OutDir = $PSScriptRoot }
$agent = Join-Path $repo "agent"

# One version, read from the agent itself. An installer and update file
# labelled newer than the agent inside would make every PC reinstall it every
# ten minutes: after the update the agent still reports the old number, so the
# update file always looks newer.
$srcVersion = [regex]::Match((Get-Content (Join-Path $agent "internal\agent\handlers.go") -Raw), 'BuildVersion\s*=\s*"([^"]+)"').Groups[1].Value
if (-not $srcVersion) { Fail "could not read BuildVersion from agent\internal\agent\handlers.go" }
if (-not $Version) { $Version = $srcVersion }
elseif ($Version -ne $srcVersion) { Fail "-Version $Version, but the agent is $srcVersion. Change BuildVersion in agent\internal\agent\handlers.go instead." }

# ------------------------------------------------------------- the one input
if (-not $Url -and -not $CertFile -and -not $Universal) {
    Write-Host @"

Give me the ERP address the client uses, exactly as it appears in their
browser's address bar:

    .\build.ps1 https://erp.client.com
    .\build.ps1 http://192.168.1.50:8080
    .\build.ps1 http://localhost:8080

"@ -ForegroundColor Yellow
    exit 1
}

$origin = $null
$isHttps = $false
$isLocal = $false

if ($Url) {
    $u = $Url.Trim()
    # A bare host is almost certainly the secure site.
    if ($u -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') { $u = "https://$u" }

    try { $parsed = [Uri]$u } catch { Fail "'$Url' is not a valid web address." }
    if ($parsed.Scheme -notin @('http', 'https')) {
        Fail "'$Url' must start with http:// or https://"
    }
    if (-not $parsed.Host) { Fail "'$Url' has no host name." }

    # Reduce to scheme://host[:port], which is what the browser reports.
    $origin = "$($parsed.Scheme)://$($parsed.Host.ToLower())"
    if (-not $parsed.IsDefaultPort) { $origin += ":$($parsed.Port)" }

    $isHttps = $parsed.Scheme -eq 'https'
    $isLocal = $parsed.Host -in @('localhost', '127.0.0.1', '::1')
}

# ------------------------------------------------------------------ toolchain
Step "Checking tools"

$go = (Get-Command go -ErrorAction SilentlyContinue).Source
if (-not $go) { Fail "Go is not installed. Get it from https://go.dev/dl/" }

$nsis = $null
foreach ($c in @("C:\Program Files (x86)\NSIS\makensis.exe",
                 "C:\Program Files\NSIS\makensis.exe")) {
    if (Test-Path $c) { $nsis = $c; break }
}
if (-not $nsis) { $nsis = (Get-Command makensis -ErrorAction SilentlyContinue).Source }
if (-not $nsis) { Fail "NSIS is not installed. Run:  winget install NSIS.NSIS" }

Write-Host "  ok"

# --------------------------------------------------------------- code signing
# A code-signing certificate names the publisher, so Windows does not warn
# "unknown publisher" when the installer is first downloaded. The settings
# live outside the repository, in %USERPROFILE%\.printbridge\codesign.json:
#   {"thumbprint": "<id of a certificate in Cert:\CurrentUser\My>"}
#       a certificate Windows can sign with: a cloud-signing app (SSL.com
#       eSigner, Certum SimplySign) or a USB token puts it in that store; or
#   {"command": "signtool sign /fd SHA256 /tr <server> /td SHA256 \"{file}\""}
#       any other signer's own tool; {file} is the program to sign.
# "timestamp" (optional, thumbprint only) is the time-stamp server; it keeps
# a signature trusted after the certificate expires. Default: DigiCert's.
Step "Code signing"

if (-not $CodeSign) { $CodeSign = Join-Path $env:USERPROFILE ".printbridge\codesign.json" }
$signCfg = $null
$signCert = $null
if (Test-Path $CodeSign) {
    try { $signCfg = Get-Content $CodeSign -Raw | ConvertFrom-Json } catch { Fail "$CodeSign is not valid JSON." }
    if ($signCfg.thumbprint) {
        $tp = ($signCfg.thumbprint -replace '[^0-9A-Fa-f]', '').ToUpper()
        $signCert = Get-Item "Cert:\CurrentUser\My\$tp" -ErrorAction SilentlyContinue
        if (-not $signCert) { Fail "certificate $tp is not in Cert:\CurrentUser\My - is the signing app running and signed in?" }
        if (-not $signCert.HasPrivateKey) { Fail "certificate $tp has no signing key on this PC - is the token plugged in?" }
        if ($signCert.NotAfter -lt (Get-Date)) { Fail "certificate $tp expired on $($signCert.NotAfter.ToString('yyyy-MM-dd')) - renew it." }
        Write-Host ("  ok - signed as {0}, certificate valid to {1:yyyy-MM-dd}" -f $signCert.GetNameInfo('SimpleName', $false), $signCert.NotAfter)
    } elseif ($signCfg.command) {
        if ($signCfg.command -notmatch '\{file\}') { Fail "the command in $CodeSign has no {file}." }
        Write-Host "  ok - signed by the command in $CodeSign"
    } else {
        Fail "$CodeSign needs a thumbprint or a command."
    }
} else {
    Write-Host "  none - unsigned; Windows warns once at the first download (README: Code signing)" -ForegroundColor Yellow
}

# SignFile signs one program and checks the result. It must run before
# anything records the file's hash: the agent before it goes into the
# installer, the installer before printbridge-update.json is signed.
function SignFile($path) {
    if (-not $signCfg) { return }
    if ($signCert) {
        $ts = if ($signCfg.timestamp) { $signCfg.timestamp } else { "http://timestamp.digicert.com" }
        $r = Set-AuthenticodeSignature -FilePath $path -Certificate $signCert -HashAlgorithm SHA256 -TimestampServer $ts -IncludeChain NotRoot
        if (-not $r.SignerCertificate) { Fail "signing $path failed: $($r.StatusMessage)" }
    } else {
        # A one-line .cmd file runs the command exactly as written, quotes
        # and all, which passing it through PowerShell's arguments does not.
        $bat = Join-Path $env:TEMP "printbridge-sign.cmd"
        Set-Content -Path $bat -Value ("@echo off`r`n" + $signCfg.command.Replace('{file}', $path)) -Encoding ascii
        & $bat
        $code = $LASTEXITCODE
        Remove-Item $bat -ErrorAction SilentlyContinue
        if ($code -ne 0) { Fail "signing $path failed (see above)" }
    }
    $s = Get-AuthenticodeSignature -FilePath $path
    if (-not $s.SignerCertificate) { Fail "$path has no signature after signing" }
    if ($signCert -and $s.SignerCertificate.Thumbprint -ne $signCert.Thumbprint) { Fail "$path was signed by another certificate" }
    if (-not $s.TimeStamperCertificate) { Fail "$path has no time stamp; its signature would stop being trusted when the certificate expires" }
    if ($s.Status -ne 'Valid') { Write-Host "  WARNING: Windows does not trust this signature: $($s.StatusMessage)" -ForegroundColor Yellow }
    Write-Host "  signed $(Split-Path $path -Leaf)"
}

# ---------------------------------------------------------------- release key
# Agents carry the release PUBLIC key and replace themselves with any newer
# installer whose printbridge-update.json the private key signed (203.3). The
# private key lives in %USERPROFILE%\.printbridge, never in a repository.
# pbsign is built into %TEMP%: a freshly built program may not write under
# Documents\ on this machine (Controlled Folder Access).
Step "Release key"

$pbsign = Join-Path $env:TEMP "printbridge-pbsign.exe"
Push-Location $agent
try {
    & $go build -o $pbsign ./cmd/pbsign
    if ($LASTEXITCODE -ne 0) { Fail "the pbsign build failed (see above)" }
} finally {
    Pop-Location
}
$releaseKey = (& $pbsign pubkey 2>$null)
if ($LASTEXITCODE -ne 0 -and $Universal) {
    # First universal build on this machine: make the key once.
    & $pbsign keygen | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "could not create the release key (see above)" }
    $releaseKey = (& $pbsign pubkey)
    Write-Host "  NEW release key in $env:USERPROFILE\.printbridge - back up release-key.pem." -ForegroundColor Yellow
    Write-Host "  Without it, installed agents can no longer update themselves." -ForegroundColor Yellow
}
if ($releaseKey) {
    Write-Host "  ok - this build updates itself from signed releases"
} else {
    Write-Host "  none - this build will not update itself (only -Universal makes a key)"
}

# --------------------------------------------------------------------- agent
Step "Building PrintBridge"

$exe = Join-Path $repo "out\printbridge-agent.exe"
New-Item -ItemType Directory -Force -Path (Split-Path $exe) | Out-Null

# -H windowsgui: it lives in the notification area; a console window flashing
# up at every logon looks like something broke.
$ldflags = "-s -w -H windowsgui"
if ($releaseKey) { $ldflags += " -X printbridge/agent/internal/update.releaseKey=$releaseKey" }

Push-Location $agent
try {
    & $go build "-ldflags=$ldflags" -o $exe ./cmd/printbridge-agent
    if ($LASTEXITCODE -ne 0) { Fail "the Go build failed (see above)" }
} finally {
    Pop-Location
}
Write-Host ("  ok ({0:N1} MB)" -f ((Get-Item $exe).Length / 1MB))
SignFile $exe

# ----------------------------------------------------------------- installer
Step "Building the installer"

$nsisArgs = @("/DAGENT=$exe", "/DVERSION=$Version")

if ($Universal) {
    if ($origin) { Fail "-Universal is the installer for every client - leave the address out." }
    $nsisArgs += "/DUNIVERSAL=1"
    # 203.2: no local TLS root, so no certificate question. The ERP's page
    # reaches the agent on ws://127.0.0.1, which browsers allow from https
    # (loopback counts as secure; Edge 157 checked 2026-11-15).
    Write-Host "  ERP address   every https://*.wholeops.in address; any other is asked about once at the PC"
    Write-Host "  secure site   yes - over ws://127.0.0.1, no certificate question"
}

if ($origin) {
    $nsisArgs += "/DURL=$origin"
    Write-Host "  ERP address   $origin"

    if ($isHttps) {
        # Secure page -> needs wss:// -> needs the local TLS root, which
        # Windows makes the user confirm once.
        $nsisArgs += "/DHTTPS_ORIGIN=1"
        $nsisArgs += "/DORIGIN=$origin"
        Write-Host "  secure site   yes - each PC confirms ONE certificate during install" -ForegroundColor Yellow
    } elseif (-not $isLocal) {
        # Plain http on another machine: the browser still has to be told
        # this site may reach a local service.
        $nsisArgs += "/DORIGIN=$origin"
        Write-Host "  secure site   no - installs silently"
    } else {
        Write-Host "  secure site   no (local) - installs silently"
        # The easiest mistake to make: building with the address from YOUR
        # browser and sending it to a client whose browser shows something else.
        Write-Host ""
        Write-Host "  NOTE: 'localhost' means 'this same computer'. This installer only" -ForegroundColor Yellow
        Write-Host "        works on a PC that opens the ERP at $origin" -ForegroundColor Yellow
        Write-Host "        - usually just yours. For a CLIENT, use the address shown" -ForegroundColor Yellow
        Write-Host "        in THEIR browser when they open the ERP." -ForegroundColor Yellow
    }
}

if ($CertFile) {
    $CertFile = (Resolve-Path $CertFile).Path
    $nsisArgs += "/DCERT=$CertFile"
    Write-Host "  pinned cert   $CertFile"
}

$nsisArgs += (Join-Path $PSScriptRoot "printbridge.nsi")

$nsisOut = & $nsis @nsisArgs 2>&1
if ($LASTEXITCODE -ne 0) {
    $nsisOut | Select-Object -Last 15 | ForEach-Object { Write-Host "  $_" }
    Fail "the installer build failed (see above)"
}

$built = Join-Path $PSScriptRoot "printbridge-setup.exe"
if (-not (Test-Path $built)) { Fail "no installer was produced" }

# Name it after the client so installers for different clients cannot be
# confused when they sit side by side in Downloads.
$name = "printbridge-setup.exe"
if ($origin) {
    $tag = ([Uri]$origin).Host -replace '[^a-zA-Z0-9.-]', '_'
    if (-not ([Uri]$origin).IsDefaultPort) { $tag += "_" + ([Uri]$origin).Port }
    $name = "printbridge-setup-$tag.exe"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$final = Join-Path (Resolve-Path $OutDir) $name
Move-Item $built $final -Force
SignFile $final

# The universal installer is the ERP's Windows download; the Mac app stays a
# per-client build (it has no wake link or "allow?" box yet).
if ($Universal) {
    # The signed update file goes beside it: every installed agent reads it
    # from the ERP and replaces itself with this build.
    Step "Signing the update file"
    $sigTmp = Join-Path $env:TEMP "printbridge-update.json"
    & $pbsign sign -installer $final -version $Version -out $sigTmp
    if ($LASTEXITCODE -ne 0) { Fail "signing failed (see above)" }
    Copy-Item $sigTmp (Join-Path (Resolve-Path $OutDir) "printbridge-update.json") -Force
    Remove-Item $sigTmp -ErrorAction SilentlyContinue
    Set-Content -Path (Join-Path (Resolve-Path $OutDir) "printbridge-version.txt") -Value $Version -NoNewline -Encoding ascii

    Write-Host ""
    Write-Host ("DONE - $final ({0:N1} MB)" -f ((Get-Item $final).Length / 1MB)) -Foreground Green
    Write-Host "       with printbridge-update.json and printbridge-version.txt beside it" -Foreground Green
    if ($Open) { Start-Process explorer.exe "/select,`"$final`"" }
    return
}

# ----------------------------------------------------------------- the Mac app
# The same address, built for macOS: PrintBridge.app in a zip. Cross-compiled
# here - Go builds for both Intel and Apple Silicon Macs from Windows - and
# packaged by agent/cmd/mkmacapp, which needs no Mac.
Step "Building the Mac version"

$macName = "printbridge-mac.zip"
if ($name -match '^printbridge-setup-(.+)\.exe$') { $macName = "printbridge-mac-$($Matches[1]).zip" }

# Intermediate files go to %TEMP%: a freshly built program is not allowed to
# write under Documents\ on this machine (Controlled Folder Access).
$work = Join-Path $env:TEMP "printbridge-mac-build"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$macAmd = Join-Path $work "agent-amd64"
$macArm = Join-Path $work "agent-arm64"

$saved = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED }
Push-Location $agent
try {
    $env:CGO_ENABLED = "0"
    foreach ($arch in @(@("amd64", $macAmd), @("arm64", $macArm))) {
        $env:GOOS = "darwin"; $env:GOARCH = $arch[0]
        & $go build -ldflags="-s -w" -o $arch[1] ./cmd/printbridge-agent
        if ($LASTEXITCODE -ne 0) { Fail "the Mac ($($arch[0])) build failed (see above)" }
    }
} finally {
    # Restore BEFORE running the packaging tool below: left set to darwin,
    # `go run` would build a Mac program and Windows could not run it.
    foreach ($k in $saved.Keys) {
        if ($null -eq $saved[$k]) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue }
        else { Set-Item "Env:$k" $saved[$k] }
    }
    Pop-Location
}

$macTmp = Join-Path $work $macName
$mkArgs = @("run", "./cmd/mkmacapp",
    "-amd64", $macAmd, "-arm64", $macArm,
    "-icns", (Join-Path $PSScriptRoot "PrintBridge.icns"),
    "-version", $Version, "-out", $macTmp)
if ($origin)   { $mkArgs += @("-url", $origin) }
if ($CertFile) { $mkArgs += @("-cert", $CertFile) }

Push-Location $agent
try {
    & $go @mkArgs
    if ($LASTEXITCODE -ne 0) { Fail "packaging the Mac app failed (see above)" }
} finally {
    Pop-Location
}

$macFinal = Join-Path (Resolve-Path $OutDir) $macName
Copy-Item $macTmp $macFinal -Force
Write-Host ("  ok ({0:N1} MB, Intel + Apple Silicon)" -f ((Get-Item $macFinal).Length / 1MB))

Write-Host ""
Write-Host "DONE - two files, one for each kind of computer:" -ForegroundColor Green
Write-Host ""
Write-Host "  Windows PCs:  $name"
Write-Host ("                {0:N1} MB - they double-click it" -f ((Get-Item $final).Length / 1MB))
Write-Host ""
Write-Host "  Macs:         $macName"
Write-Host ("                {0:N1} MB - they open it, then double-click PrintBridge" -f ((Get-Item $macFinal).Length / 1MB))
Write-Host @"

Both are in:  $(Resolve-Path $OutDir)

Send each client the file for the computers they use.
(Silent install for IT on Windows:  $name /S)
"@

# Show the finished file in File Explorer, highlighted, so nobody has to go
# hunting for where it was saved.
if ($Open) {
    Start-Process explorer.exe -ArgumentList "/select,`"$final`""
}
