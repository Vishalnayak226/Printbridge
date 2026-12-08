# PrintBridge protocol

What a host app has to implement to drive the agent. The wire protocol is
QZ Tray's, unchanged — a PrintBridge build and a stock QZ Tray are
interchangeable from the browser's point of view. That is deliberate: it means
`client/printbridge.js` works against either, and an app can migrate machines
one at a time.

Everything below was read off the upstream source at `v2.3.0`, not from the
QZ docs, which are thinner than the code.

---

## Shape of it

```
browser                        your server                  agent (localhost)
   │                                │                              │
   │  GET  certificateUrl           │                              │
   ├───────────────────────────────►│                              │
   │  { certificate: "PEM" }        │                              │
   │◄───────────────────────────────┤                              │
   │                                │                              │
   │        open WebSocket  wss://localhost.qz.io:8181 ───────────►│
   │                                │                              │
   │        {"call":"getVersion",...}  (unsigned)  ───────────────►│
   │                                │                              │
   │        send certificate ─────────────────────────────────────►│
   │                                │                              │
   │  POST signUrl {request:"<hex>"}│                              │
   ├───────────────────────────────►│                              │
   │  { signature, algorithm }      │                              │
   │◄───────────────────────────────┤                              │
   │        {"call":"print", ..., "signature":"..."}  ────────────►│
```

The payload never leaves the browser for signing — only its 64-char digest.
A 5MB marketplace label PDF is hashed locally, so signing stays a few hundred
bytes regardless of job size.

---

## Transport

The agent listens on loopback only.

| | Ports | Host |
|---|---|---|
| Secure (`wss://`) | 8181, 8282, 8383, 8484 | `localhost.qz.io` |
| Insecure (`ws://`) | 8182, 8283, 8384, 8485 | `127.0.0.1` |

Try them in order; the agent uses the first free port in the list, so a second
instance (or a stock QZ Tray left installed) lands on 8282 and the client must
walk the list to find it. This is why `provision.template.json` removes QZ Tray
rather than leaving it alongside.

**An `https://` page can use the plain socket too** — `client/printbridge.js`
tries `ws://127.0.0.1` first from every page. Browsers treat `http://` and
`ws://` to the loopback address as *potentially trustworthy*, so it is not
mixed content: Edge 157, Chrome and Firefox allow it (Edge checked
2026-11-15). That is why the universal Windows installer adds no TLS root and
asks no certificate question. Safari does not allow it.

**`wss://` is the fallback**, and the only way for a stock QZ client, which
never tries `ws://` from an https page. It needs the dotted-host form, because
browsers refuse a TLS certificate issued for the bare name `localhost`.
`localhost.qz.io` is a public DNS name that resolves to `127.0.0.1`, which is
how a loopback socket gets a hostname a certificate can legitimately cover.

At install the agent generates its own chain for both names and trusts it
machine-locally (`CertificateChainBuilder.DEFAULT_HOSTNAMES`), so no public CA
is involved. Chrome and Edge read the OS trust store and accept it; Firefox
does not by default, which is why the provisioning template pushes
`Certificates: { ImportEnterpriseRoots: true }`.

> **Residual third-party dependency.** `localhost.qz.io` is in a DNS zone QZ
> Industries controls. If that record ever disappeared, `https://` pages would
> lose the secure socket until clients were reprovisioned. `http://` pages are
> unaffected (they use bare `localhost`). To cut the tie entirely, add your own
> A record pointing at `127.0.0.1`, add it to `DEFAULT_HOSTNAMES` in a source
> patch, and set `secureHost` in the client config. Not worth doing until it
> actually matters, but it is the one upstream string a self-hosted build still
> leans on.

Recent Chromium blocks a public page from opening a loopback socket until the
origin is permitted (Local Network Access). Provisioning handles this with a
machine-level policy; without it, an operator has to set it per browser
profile by hand, which is the fiddliest step in any manual setup.

---

## Message format

Every call:

```json
{
  "call": "print",
  "params": { "printer": {...}, "options": {...}, "data": [...] },
  "timestamp": 1760000000000,
  "uid": "a1b2c3",
  "position": { "x": 960, "y": 540 },
  "signature": "<base64>",
  "signAlgorithm": "SHA512"
}
```

`uid` correlates the reply and only needs to be unique among a page's in-flight
calls. `position` tells the agent which screen to raise any dialog on — on a
multi-monitor packing bench, omitting it puts the prompt on monitor 1 where
nobody is looking.

### Calls this module's client uses

| Call | Signed | Returns |
|---|---|---|
| `getVersion` | no | version string |
| `printers.find` | yes | array of OS printer names |
| `printers.getDefault` | yes | default printer name |
| `print` | yes | null on success |
| `printbridge.version` | yes | PrintBridge's own release, such as `"0.3.0"` (PrintBridge only, 0.2.0 on) |
| `networking.hostname` | yes | the computer's name (0.3.0 on) |
| `printbridge.update` | yes | `{current, latest, status, error}` — see **Updates** (0.3.0 on) |

`getVersion` must be the first call, before the certificate is sent — the
handshake order matches the official client and the agent is strict about it.

From 0.3.3 on Windows, `print` first asks Windows whether the printer would
print now. Windows holds a job for a USB printer that is unplugged or off and
prints it whenever the printer is next plugged in, so such a job is refused
instead, with the reason as the error, ready to show to the user:

- `The printer "<name>" is off or unplugged.`: a USB queue with no printer on
  its port, or a queue Windows has marked offline;
- `The printer "<name>" is set to Use Printer Offline in Windows.`: a USB
  printer that is plugged in, with that box ticked;
- `The printer "<name>" is paused in Windows.`

Paper-out, jam and other error bits do not refuse a job: Windows clears them
for a USB printer only when a job goes through. Anything Windows cannot answer
lets the job through, as before.

Any web page can open the socket. From 0.3.2 a page the agent does not trust
(address not allowed, certificate not trusted) gets `getVersion` and nothing
else: the unsigned `websocket.getNetworkInfo` and `printers.getStatus` refuse
it too, since they would tell any site the computer's name and printers. At
most 32 sockets are open at once (HTTP 503 past that), and the *Allow
printing?* box shows one at a time and stops after three answers of No until
the agent restarts.

---

## Updates

PrintBridge 0.3.0 on replaces itself: a PC installs it once and never again.
The host app serves two files beside each other and calls `printbridge.update`
once per page load; the agent does the rest.

```
/downloads/printbridge-setup.exe       the installer
/downloads/printbridge-update.json     its signed update file
```

```jsonc
// printbridge-update.json, written by: pbsign sign -installer printbridge-setup.exe -version 0.3.0
{
  "product": "PrintBridge",
  "version": "0.3.0",
  "file": "printbridge-setup.exe",
  "size": 2621440,
  "sha256": "<hex>",
  "signature": "<base64 Ed25519>"
}
```

The signature is Ed25519 over these exact bytes (each line ends `\n`):

```
PrintBridge update
version 0.3.0
file printbridge-setup.exe
size 2621440
sha256 <hex>
```

What the agent does with `printbridge.update` (params `null`, or
`{"path": "/some/update.json"}` to name another file **on the same site**):

1. Refuses unless the call is signed **and** the page's address is one the
   agent trusts by address (built in, or answered *Yes* in *Allow printing?*).
   A page trusted only through a pinned certificate cannot trigger an update.
2. Fetches the update file from the calling page's own origin. The path cannot
   leave that site (`//host`, `\\host`, schemes and relative paths are refused).
3. Checks the signature against the public key built into the agent
   (`-X printbridge/agent/internal/update.releaseKey=<base64>`, set by
   `installer/build.ps1`). A build without the key answers `off` and never
   fetches anything.
4. Accepts only a version newer than its own (dotted numbers; a suffix such as
   `-beta` never counts as newer).
5. Downloads the installer from the same folder (64 MB cap), checks its size
   and SHA-256, waits until no print is running (at most 5 minutes), runs it
   with `/S` and exits. The installer replaces the program in place and starts
   it again; trusted addresses, logon start and printer choices are kept.

Checks happen at most every 10 minutes however many tabs ask; until then the
last answer is returned. One installer file runs at most three times (its
SHA-256 is recorded in `update\last-update.txt`): an update file naming a
newer version than the program inside it would otherwise look newer after
every install, and every PC would reinstall it for ever. `build.ps1` takes
the version from the agent's `BuildVersion`, so its own builds cannot be
mislabelled. `status` is one of:

| status | meaning |
|---|---|
| `current` | nothing newer on this site |
| `updating` | the new installer is downloading or running; the agent will be gone for a few seconds |
| `off` | this build has no release key (a developer build) |
| `unsupported` | this platform cannot install updates by itself (macOS, Linux) |
| `failed` | `error` says why (bad signature, size, hash, download) |

**The release key.** `pbsign keygen` creates it once at
`%USERPROFILE%\.printbridge\release-key.pem`; it never goes into a repository.
Back it up: an agent only accepts updates signed by the key it was built with,
so losing it means one manual install per PC of a build with a new key.

### Installing it the first time

A host app can offer the install itself: when `connect()` fails on Windows and
the page has never reached the agent, show one *Install PrintBridge* box whose
button downloads `printbridge-setup.exe`, then poll `connect()` every couple of
seconds. The per-user installer asks nothing and starts the agent, so the
waiting print can go out as soon as `connect()` succeeds. The Wholeops ERP does
this in `public/print-routing.js` (`offerInstall`).

---

## Signing — the part that silently breaks

The agent verifies like this (`qz/auth/Certificate.java`):

```java
verifier.update(StringUtils.getBytesUtf8(DigestUtils.sha256Hex(data)));
verifier.verify(Base64.decodeBase64(signature));   // SHA512withRSA
```

where `data` is (`qz/ws/PrintSocketClient.java`):

```java
new JSONObject(message, new String[] {"call", "params", "timestamp"}).toString()
```

So:

1. Build the JSON `{"call":…,"params":…,"timestamp":…}` — **exactly these three
   keys, in exactly this order**.
2. SHA-256 it, lowercase hex.
3. The server signs **the UTF-8 bytes of that hex string** with `SHA512withRSA`
   and returns base64.

Get any of that wrong — reorder the keys, sign the raw 32 digest bytes instead
of the 64-character hex string, uppercase the hex — and the agent rejects the
signature **with no useful error**. It just falls back to prompting the
operator on every job, which reads as "silent printing doesn't work" rather
than as a signing bug. Budget for this; it is the single most common way an
integration fails.

### Endpoints your server must expose

**`POST signUrl`**

```jsonc
// request
{ "request": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" }
// response
{ "signature": "<base64 SHA512withRSA>", "algorithm": "SHA512" }
```

**`GET certificateUrl`**

```jsonc
{ "certificate": "-----BEGIN CERTIFICATE-----\nMIID…\n-----END CERTIFICATE-----\n" }
```

Both should sit behind your normal session auth. Treat `signUrl` as a signing
oracle and rate-limit it: it will sign any digest presented, so an
authenticated attacker could use it to sign a print job you did not intend.
The blast radius is "prints something on a printer in your building", which is
why this is a note and not a blocker — but it is the reason the endpoint should
not be public.

See `examples/sign-reference.go` for a complete implementation.

---

## Print payload

`params.data` is an array of items:

```jsonc
[
  { "type": "raw",   "format": "command", "flavor": "plain",  "data": "^XA^FO30,40^A0N,90,90^FDHELLO^FS^XZ" },
  { "type": "raw",   "format": "command", "flavor": "base64", "data": "G0A=" },
  { "type": "pixel", "format": "pdf",     "flavor": "base64", "data": "JVBERi0…" },
  { "type": "pixel", "format": "html",    "flavor": "plain",  "data": "<html>…</html>" }
]
```

- **`raw`** hands bytes straight to the printer. Use for ZPL, TSPL and ESC/POS.
  Fast, sharp, and produces a genuinely scannable barcode because the printer's
  own firmware draws it.
- **`pixel`** rasterises through the OS driver. Use for PDF and HTML on
  ordinary laser/inkjet printers.

A thermal printer driven as `pixel` works but prints noticeably slower and
softer. A receipt or invoice sent as `raw` to a *ZPL* printer prints garbage —
ZPL and ESC/POS are unrelated command sets, so the host app has to know which
language each physical printer speaks and pick the path accordingly.

`params.options` is the agent's print config. Send it **in full**, not as a
partial object: the agent reads these keys directly, and omitting one makes it
fall back to a per-machine driver default — exactly the inconsistency silent
printing exists to remove. `client/printbridge.js` holds the complete default
set in `DEFAULT_OPTIONS`.
