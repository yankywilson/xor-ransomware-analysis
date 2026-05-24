# FUCKFBI — Indicators of Compromise

**Author:** yankywilson
**Date:** May 2026
**TLP:** CLEAR

## File hashes

| Type | Value |
|---|---|
| SHA-256 | `d930945fa5d91245a39b6d0fd9710a5c4181493f2249bc548fc43e038be13e7a` |
| SHA-1 | `619f8e74bca1714fd1101add5e322bcc70cac46f` |
| MD5 | `5427a27f0341c14a323b7ca0a6213659` |

## File properties

| Property | Value |
|---|---|
| Format | PE64 |
| Architecture | AMD64 |
| Subsystem | Console |
| Compiler | Go 1.25.3 |
| Size | 2.94 MiB (3,386,792 bytes) |
| Symbols | Not stripped |
| DWARF | Intact (no `-trimpath`) |

## Triage sample

| Property | Value |
|---|---|
| Sample ID | `260524-qz2ntsdz9q` |
| URL | https://tria.ge/260524-qz2ntsdz9q |
| Family tag | `fuckfbi` |
| Behavior tag | `ransomware` |
| Score | `10/10` |

## Files dropped by the malware

| Path | Purpose |
|---|---|
| `decryption_key.fuckfbi` | 32-byte AES-grade random key, **plaintext**. Written before encryption begins. Recovery file. |
| `READ_ME_FBI.txt` | 766-byte ransom note dropped in the working directory |
| `<original>.fuckfbi` | XOR-encrypted version of each targeted user file; original is then deleted |

## File extensions modified

| Extension added | To victim files in |
|---|---|
| `.fuckfbi` | Files under the six target directories |

## Target directories (built from `%USERPROFILE%`)

```
%USERPROFILE%\Documents
%USERPROFILE%\Pictures
%USERPROFILE%\Downloads
%USERPROFILE%\Desktop
%USERPROFILE%\Videos
%USERPROFILE%\Music
```

## Operator artifacts

| Field | Value |
|---|---|
| Windows username (compile-time) | `Martin` |
| Go source path (compile-time) | `C:/Users/Martin/evil golang/ransom/main.go` |
| Source file lines (lower bound) | 191 |
| Contact email | `decrypt2024@protonmail.com` |
| Bitcoin address (note) | `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` — Satoshi's genesis-block address, placeholder/troll |
| Ransom amount (note) | 0.5 BTC |
| Deadline (note) | 72 hours |

## Hardcoded fallback key

Activates only if `crypto/rand.Read` returns an error. ASCII bytes embedded in the binary:

```
default_fault_key_y_1234567890123456789012
```

The literal string `default_fault_key` is the most distinctive single substring for static detection.

## Embedded strings (high-signal)

```
[+] Generated encryption key: %x...
[-] Failed to save key: %v
[*] Scanning: %s
[+] Encrypted: %s -> %s
[-] Skipped system file: %s
[-] Failed to create README: %v
.fuckfbi
decryption_key.fuckfbi
YOUR PERSONAL FILES HAVE BEEN ENCRYPTED!
File extensions changed to .fuckfbi
decrypt2024@protonmail.com
1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
default_fault_key
```

## Process-tree artifacts (from Triage)

Spawns hidden PowerShell with the following command:

```powershell
powershell -WindowStyle Hidden -Command "
$wallpaperPath = \"$env:TEMP\\wallpaper.png\"
Invoke-WebRequest -Uri \"https://i.postimg.cc/HnfWbLDC/dwdwd.png\" -OutFile $wallpaperPath
Add-Type -TypeDefinition @\"
using System;
using System.Runtime.InteropServices;
public class Wallpaper {
[DllImport(\"user32.dll\", CharSet = CharSet.Auto)]
public static extern int SystemParametersInfo(int uAction, int uParam, string lpvParam, int fuWinIni);
}
\"@
[Wallpaper]::SystemParametersInfo(0x0014, 0, $wallpaperPath, 0x01)
"
```

## Network IOCs

| URL | Purpose |
|---|---|
| `https://i.postimg.cc/HnfWbLDC/dwdwd.png` | Wallpaper image — "ooops, your files are encrypted!!" on black background |

**Important**: across three sandbox detonations (Win10 LTSC, Win10 v2004, Win11) totaling 19,550 packets over 150 seconds, this URL produced **zero observable traffic**. The binary itself produces no other network IOCs. Network-only detection will not catch this sample.

## MITRE ATT&CK mapping

| Tactic | Technique | Note |
|---|---|---|
| TA0002 Execution | T1059.001 PowerShell | Hidden PowerShell child process for wallpaper |
| TA0005 Defense Evasion | T1112 Modify Registry | Wallpaper change via `SystemParametersInfo` |
| TA0007 Discovery | T1083 File and Directory Discovery | `filepath.Walk` over six user dirs |
| TA0040 Impact | T1486 Data Encrypted for Impact | XOR-based file encryption |

## Detection coverage at time of writing

| Source | Coverage |
|---|---|
| VirusTotal | None |
| MalwareBazaar | None |
| ThreatFox | None |
| URLhaus | None |
| YARAify | None |
| ANY.RUN TI | None |
| Hunt.io | None |
| Joe Sandbox public | None |
| Public CTI vendor reports | None |
| Removal-guide content farms | PCRisk only (generic, no operator pivots) |

---

**Repo:** https://github.com/yankywilson/fuckfbi-ransomware
