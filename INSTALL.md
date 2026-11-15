# Setting up printing for a client

No typing commands. Just double-clicks.

> **A Wholeops client needs none of this.** The first print on a computer
> without PrintBridge shows *Install PrintBridge*: click **Install**, open the
> downloaded file, and the print goes out by itself. New versions replace
> themselves; nobody installs it twice. (**Download PrintBridge** in the ERP's
> Print Setup does the same by hand.) The steps below are for an ERP at any
> other address.

---

## Part 1 — You make the installer (once per client)

**1. Open the PrintBridge folder** (the one this file is in)

**2. Double-click `Make-Installer`**

A blue window opens.

**3. Type your client's ERP address, then press Enter**

Copy it from the top of the client's web browser. For example:

```
https://erp.clientname.com
```

**4. Wait about a minute**

A window pops up showing **two** new files, named after the client:

```
printbridge-setup-erp.clientname.com.exe     ← for Windows PCs
printbridge-mac-erp.clientname.com.zip       ← for Macs
```

They live in `PrintBridge > installer`, in case you need to find them again.

**5. Send the client the file for their computers**

Windows PCs get the `.exe`. Macs get the `.zip`. A client with both gets both.
Email, WhatsApp, Google Drive, USB stick — whatever you normally use.

---

## Part 2 — The client installs it (once per computer)

### On a Windows PC

**Double-click the `.exe` file.**

That's all. A small printer icon appears near the clock, bottom-right of the
screen. PrintBridge now starts by itself whenever the computer turns on.

> **If the address starts with `https://`**, Windows asks once:
> *"Do you want to install this certificate?"* — click **Yes**.
> For `http://` addresses there is no question at all.

### On a Mac

**1.** Double-click the `.zip` file. A folder appears.

**2.** In that folder, double-click **PrintBridge**.

**3. The first time only**, the Mac says PrintBridge "cannot be opened" or that
Apple "could not verify" it. That is normal. To allow it:

- Click **Done**
- Open the **Apple menu  → System Settings → Privacy & Security**
- Scroll down. Next to *"PrintBridge was blocked"*, click **Open Anyway**
- Type the Mac's password, then click **Open Anyway** again

**4.** A message says ***"PrintBridge is installed and running."*** Done.

PrintBridge now starts by itself whenever someone logs in to the Mac. The
folder can be deleted, or kept: double-clicking PrintBridge again shows whether
it's running, with a button to uninstall it.

> **If the address starts with `https://`**, the Mac asks for its password once
> during step 4 (to trust PrintBridge's secure connection).
> For `http://` addresses there is no question at all.

> **If the Mac says PrintBridge "is damaged"**: open **Terminal**, type
> `xattr -cr ` (with a space after it), drag PrintBridge into the Terminal
> window, press **Return**, then double-click PrintBridge again. The same
> steps are in *"How to install PrintBridge.txt"* inside the zip.

> **Why the "cannot be opened" step?** Apple blocks any downloaded app it hasn't
> checked. Having Apple check PrintBridge needs an Apple Developer account
> ($99 a year). Until then, each Mac needs this one-time "Open Anyway".

---

## Is it working?

**On a Mac:** double-click PrintBridge. It says *"PrintBridge is running"* and
which ERP address it prints for. (There is no icon near the Mac's clock.)

**On Windows:** look near the clock for the printer icon and **right-click** it.

| What you see | What it means |
|---|---|
| **Ready – printing for https://erp.clientname.com** | Working |
| **Not configured – no ERP address set** | The installer was made without an address. Make it again (Part 1) |
| No icon at all | Not running. Open **PrintBridge** from the Start menu |
| The ERP says printing was refused | The client opens the ERP at a **different** address than the one you typed. Look at their browser and make the installer again. `erp.client.com` and `www.erp.client.com` count as different |
| "Printed" but no paper came out | The printer is set to the wrong type in the ERP — check **Masters → Printer → Printer Language** |
| **Mac:** ERP says the printer was not found | Mac printer names differ from Windows ones (often `_` instead of spaces). In the ERP use **Detect Printers** on that Mac and copy the exact name into **Masters → Printer → OS Printer Name** |
| **Mac:** HTML documents fail, PDFs and labels work | HTML printing on a Mac needs Google Chrome or Microsoft Edge installed |

---

## Removing it

**Windows:** *Settings → Apps → PrintBridge → Uninstall*.
**Mac:** double-click PrintBridge → **Uninstall** → **Remove**.

Either way it removes everything it added.

---

<details>
<summary>For IT people</summary>

- Silent install: `printbridge-setup-….exe /S`
- Installs per-user to `%LOCALAPPDATA%\PrintBridge` — no administrator rights
- The ERP address is in `erp-url.txt` in that folder (one per line); edit it and
  restart PrintBridge to change it
- Log: `%LOCALAPPDATA%\PrintBridge\printbridge.log`
- Command-line build: `installer\build.ps1 https://erp.clientname.com`
- For an `https://` fleet, push the local certificate to the machine store from
  your device-management tool to avoid the per-user prompt

**Why there are no certificate files:** PrintBridge trusts the ERP's
*address*. When a page connects, the browser reports where the page came from,
and the page cannot fake that — so another website cannot pass itself off as
the ERP, even with a copy of its certificate. Every print is still checked
against the ERP's own signature.

</details>
