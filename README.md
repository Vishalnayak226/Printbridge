# PrintBridge

Silent, one-click printing from a web app to a named local printer.

**One 6.6 MB binary. No runtime to install. No dependencies. No licence cost.**

Speaks the same loopback WebSocket protocol as QZ Tray, so a page already
written against that protocol works unchanged — but it is an independent Go
implementation, not a fork or a rebuild. Nothing in it is derived from
LGPL code, so there are no licence obligations of any kind.

```
                 QZ Tray          PrintBridge
Installer        138.5 MB         6.6 MB
Installed        226 MB           6.6 MB
Runtime needed   bundled JRE      none
Dependencies     ~80 jars         zero
Licence          LGPL-2.1         ours outright
```

---

## Status

**Ready to deploy.** For the Wholeops ERP there is one installer for every
client, served by the ERP itself. A PC installs it **once**: the first print
on a computer without it offers *Install PrintBridge*, the installer asks
nothing, and from 0.3.0 every later release replaces itself in place (see
**Updates** in [docs/PROTOCOL.md](docs/PROTOCOL.md)).

To release a new version, raise `BuildVersion` in
`agent/internal/agent/handlers.go` (the build reads the version from there),
then:

```powershell
installer\build.ps1 -Universal -OutDir $env:TEMP\pb
# writes three files; copy all three to ERP\public\downloads:
#   printbridge-setup.exe     the installer
#   printbridge-update.json   its signed update file (installed agents read it)
#   printbridge-version.txt   the version, for the ERP's Print Setup panel
```

The first `-Universal` build creates the release key
(`%USERPROFILE%\.printbridge\release-key.pem`) and builds its public half into
the agent. **Back that file up and never commit it**: agents only accept
updates it signed. `go run ./cmd/pbsign verify -installer <exe>` checks a pair.

### Code signing

Unsigned, the installer gets one Windows warning per PC at the first download
(*Windows protected your PC* → **More info** → **Run anyway**). Updates are
fetched by the agent itself and are never warned about.

With a code-signing certificate the build signs the agent and the installer by
itself, before the update file records the installer's hash. The settings go in
`%USERPROFILE%\.printbridge\codesign.json`, never in the repository:

```json
{"thumbprint": "<the certificate's thumbprint>"}
```

That is for a certificate in `Cert:\CurrentUser\My`, which is where a cloud-signing
app (SSL.com eSigner, Certum SimplySign) or a USB token puts it. For a signer with
its own tool, use
`{"command": "signtool sign /fd SHA256 /tr <time-stamp server> /td SHA256 \"{file}\""}`.
The build stops if a signature or its time stamp is missing, and
`Get-AuthenticodeSignature <exe>` shows the result.

The certificate to buy is organisation-validated (OV), with its key in a cloud
signing service or on a USB token (the only kinds issued since June 2023), and it
runs at most 460 days. Microsoft's Azure Artifact Signing costs less, but in
2026 it took only organisations in the US, Canada, the EU and the UK. A new
certificate starts with no reputation: SmartScreen can still warn on the first
installs (now naming the publisher) until enough PCs have run signed builds.

It trusts `https://wholeops.in` and every `https://*.wholeops.in` address by
itself; a page from any other address gets one *Allow printing?* box on the PC
(Yes is kept in `erp-url.txt`). Every start registers the `printbridge:` link,
so the ERP can start the agent after a Quit from the tray (`-wake` exits quietly
when it is already running). An installer for one address outside that domain
is still one command — see **[INSTALL.md](INSTALL.md)**:

```powershell
installer\build.ps1 https://erp.clientname.com
```

### Trust by address, not by certificate file

QZ Tray made you copy a certificate onto every PC. PrintBridge trusts the
ERP's **address** instead. When a page connects, the browser reports which
address the page came from, and page script cannot change that — so a
different website cannot pass itself off as the ERP, even with a copy of its
certificate. Every privileged call still carries a signature, checked against
the certificate the page presents; for a trusted address the address is what
grants trust, and the signature proves the request was not altered.

A page from an address the PC does not trust gets the version and nothing
more: not the computer's name, not its printers (from 0.3.2). It can open at
most 32 sockets, and the *Allow printing?* box shows one at a time and stops
after three answers of No until PrintBridge restarts.

Proven three ways:

| | |
|---|---|
| Unit tests | 10 lookalike/attack origins rejected (suffix tricks, typosquats, wrong scheme/port, `null`) |
| Protocol tests | configured origin prints with an **empty** certificate store; other origins refused even with a valid certificate *and* signature; forged signature from the trusted origin refused |
| **Real Chromium** | identical page + certificate from the configured address → **trusted**; from any other address → **refused** |

### What works

| | Verified |
|---|---|
| WebSocket + signatures | 10/10 protocol tests, over both `ws://` and `wss://` |
| Raw ZPL / TSPL / ESC-POS | byte-exact to a real print queue (SHA-256 identical) |
| PDF | Windows' own PDF engine, no bundled rasteriser |
| HTML | headless Edge → PDF; tested with the ERP's real label markup |
| Installer | 2.5 MB, per-user, no admin; install → upgrade → uninstall all verified clean |
| Autostart + tray icon | starts at logon; icon shows *Ready – printing for …* |
| Log | `%LOCALAPPDATA%\PrintBridge\printbridge.log`, rotated at 2 MB |

`wss://` and its certificate are set up **only** when the ERP address is
`https://`. For an `http://` ERP nothing is generated and nothing prompts.

### macOS

`Make-Installer` also produces `printbridge-mac-<client>.zip`: a universal
`PrintBridge.app` (Intel + Apple Silicon, macOS 13+) built and packaged on
Windows — no Mac needed to build it.

| | |
|---|---|
| Printing | CUPS (`lp` / `lpstat`): PDF and images printed natively, ZPL/TSPL/ESC-POS with `-o raw` |
| HTML | Chrome / Edge / Chromium on the Mac, headless |
| Start at login | per-user LaunchAgent; launchd restarts it if it stops |
| Install / status / uninstall | double-click `PrintBridge.app` — native dialogs via `osascript` |
| `https://` ERPs | local root added to the login keychain (macOS asks for the password once) |
| Menu-bar icon | **none** — needs AppKit, i.e. cgo and Apple's SDK |

Verified on Windows: the macOS and Linux builds compile and vet clean; CUPS
output parsing, the LaunchAgent plist, the dialog-script escaping and the
`.icns` are unit-tested; the zip is re-read to confirm the program keeps its
executable bit, the binary is a valid universal Mach-O, and the Apple Silicon
slice carries the code signature M-series Macs require.

**Not verified: none of it has run on a Mac.** There is no Mac here. Expect
the first real install to surface something.

Unsigned: each Mac needs a one-time *System Settings → Privacy & Security →
Open Anyway*. Removing that needs Apple notarisation — an Apple Developer
account, $99/year.

### Not done

- **Never run on a Mac** — see above
- **Not yet proven on paper** — the real ERP installs it, connects to it and
  updates it, but the alignment test on the `Y468BT Label` printer still
  waits on someone at that printer
- **Unsigned on Windows** — the build signs once a certificate is set up (see
  **Code signing**); none is bought yet, so SmartScreen still warns once per PC
- USB / HID / serial, file communications, `printers.startListening` (the ERP
  uses none of these)
- Linux: the agent builds and prints through CUPS, but there is no installer,
  start-at-login or keychain step

**Known `go vet` warnings:** three "possible misuse of unsafe.Pointer", all on
memory owned by Windows (COM objects and a CryptoAPI certificate context),
outside the Go heap. Accepted deliberately; reasoning at `call()` in
`internal/print/winrt_windows.go`.

## Try it

```bash
cd agent
go build -ldflags="-s -w" -o ../out/printbridge-agent.exe ./cmd/printbridge-agent

../out/printbridge-agent.exe -list        # show printers
../out/printbridge-agent.exe -trust ./certs
```

In a page:

```html
<script src="/printbridge.js"></script>
<script>
  PrintBridge.configure({
    signUrl: '/api/v1/print/sign',
    certificateUrl: '/api/v1/print/certificate',
  });
  PrintBridge.printItems('ZDesigner ZD220-203dpi ZPL', [
    { type: 'raw', format: 'command', flavor: 'plain',
      data: '^XA^FO30,40^A0N,90,90^FDHELLO^FS^XZ' }
  ], 1);
</script>
```

Server side: two endpoints. See [docs/PROTOCOL.md](docs/PROTOCOL.md) and the
complete implementation in `examples/sign-reference.go`.

### Running the protocol tests

```bash
go run ./examples/sign-reference.go -dir ./keys -addr :8099 &
./out/printbridge-agent.exe -trust ./keys -port 8182 &
node agent/test/e2e.mjs
```

---

## Layout

```
agent/
  cmd/printbridge-agent/   entry point
  internal/ws/             RFC 6455 server + protocol envelope
  internal/auth/           certificate trust + signature verification
  internal/print/          Win32 printing (winspool), pixel paths
  internal/agent/          call handlers
  test/e2e.mjs             protocol regression tests
client/printbridge.js      portable ES5 browser client
examples/sign-reference.go complete server-side signer
docs/PROTOCOL.md           what a host app must implement
```

---

## Two things that will bite you

**1. The signature.** The agent verifies over the UTF-8 bytes of the lowercase
hex SHA-256 of `{"call":…,"params":…,"timestamp":…}` — those three keys, that
order. Sign the raw 32 digest bytes instead of the 64-char hex string, or
reorder the keys, and it fails **with no useful error**: printing silently
degrades to prompting on every job. `auth.SignedString` builds those bytes by
hand and its comment explains each reason why.

**2. Windows silently drops RAW jobs sent to a non-RAW driver.** Found while
testing: a ZPL job to "Microsoft XPS Document Writer" was accepted by every
Win32 call, returned success, and vanished — no job, no error, nothing in the
queue. The driver discarded it downstream where `WritePrinter` cannot see.
This is why a printer's language must be configured correctly; "it says it
printed but nothing came out" is usually this, not a bug in the agent.

---

## Licence position

Clean-room Go implementation of a wire protocol. Protocols are not
copyrightable and no QZ source was used, so none of QZ Tray's LGPL
obligations attach. The zero-dependency rule exists to keep it that way:
every third-party library would bring its own terms.
