# F****FBI — Go ransomware teardown

**Author:** yankywilson  
**Date:** May 2026  
**TLP:** CLEAR  
**Sample:** `d930945fa5d91245a39b6d0fd9710a5c4181493f2249bc548fc43e038be13e7a`

A complete static and dynamic analysis of FUCKFBI, a Go-compiled ransomware sample that surfaced in the Triage public corpus on 2026-05-24 with zero coverage across MalwareBazaar, ThreatFox, VirusTotal, YARAify, and Hunt.io. This repo contains the full reverse-engineering writeup, a free decryptor (the sample writes its own key to disk), a YARA rule, and the supporting IOCs.

## TL;DR

F***FBI is **real but amateur** ransomware. It encrypts user files but does so with **repeating-key XOR**, not AES. It generates a 32-byte key via `crypto/rand` and then **writes that key to disk as `decryption_key.fuckfbi` before the encryption loop begins**, making free recovery trivial for any victim who finds the key file. The operator left their Windows username (`Martin`) embedded in the binary via the unstripped Go source path. The Bitcoin address in the ransom note is Satoshi Nakamoto's genesis-block address, indicating either trolling or a placeholder.

The sample is tagged `family:fuckfbi tag:ransomware score:10/10` in the Triage public corpus but produces zero non-benign network activity across a 150-second detonation. Defenders relying on network IOC sweeps will miss it entirely.

## Why this writeup exists

Three reasons.

First, **the free decryptor**. Any victim of this specific build can recover their files by reading the `decryption_key.fuckfbi` file the malware itself dropped. The decryptor in this repo is a three-line Python script.

Second, **the mislabeling angle**. Capa reports 13 matches for AES encryption against this binary. Cross-reference analysis confirms zero of those AES symbols are called from the malware's own `main.*` functions. They exist as transitive dependencies of Go's standard library. An analyst trusting capa's automated output without validating against the call graph would describe FUCKFBI as an AES ransomware. It isn't.

Third, **the corpus-coverage finding**. Zero public sources cover this sample. One removal-guide content farm (PCRisk) has a generic page based on the ransom note text; that page mistakenly publishes Satoshi's genesis BTC address as the ransom wallet. No real CTI vendor has touched it.

## Methodology

The investigation followed a standard CTI workflow: sandbox detonation, PCAP analysis, corpus pivoting, static RE, operator-attribution pivoting.

1. **Sandbox detonation** — Triage public, three platforms (Win10 LTSC, Win10 v2004, Win11), 150-second runtime each
2. **Network analysis** — Wireshark PCAP review with progressive filter elimination
3. **Corpus pivoting** — VirusTotal, MalwareBazaar, ThreatFox, YARAify, ANY.RUN TI Lookup, Hunt.io, Joe Reverser
4. **Static identification** — Detect It Easy
5. **Static reverse engineering** — Ghidra with Go DWARF parser
6. **Capability validation** — capa from FLARE-VM
7. **Operator pivoting** — GitHub Code Search, Sourcegraph, Have I Been Pwned, Epieos

## What the wire shows

The PCAP from the Triage detonation contains **19,550 packets, 13.6 MB, across 150 seconds**. Every outbound destination resolves to one of three categories:

- **Microsoft telemetry** (`settings-win.data.microsoft.com`, `arc.msn.com`, `login.live.com`, `slscr.update.microsoft.com`, `ris.api.iris.microsoft.com`, `nexusrules.officeapps.live.com`, `dl.delivery.mp.microsoft.com`, `fe3cr.delivery.mp.microsoft.com`)
- **Microsoft CDN** (`res.public.onecdn.static.microsoft` — Cloudflare and Akamai fronted)
- **PKI / OCSP** (`c.pki.goog`, `ocsp.digicert.com`, `crl3.digicert.com`, `oneocsp.microsoft.com`, `ctldl.windowsupdate.com`)

Zero non-Microsoft, non-Google, non-PKI DNS queries. Zero TLS SNIs outside that set. Zero packets to `i.postimg.cc` despite the PowerShell wallpaper command captured in the process tree. Filter subtraction against the full whitelist returns zero residual packets.

The PowerShell `Invoke-WebRequest` to `i.postimg.cc/HnfWbLDC/dwdwd.png` is captured in Triage's process tree via ETW but **never executes on the wire**. The sandbox either lacks egress to postimg.cc, or PowerShell exited before reaching the network call, or `ChangeWallpaper` is called late in `main.main` and the binary completes its primary task (encryption) before the wallpaper request fires.

The wire alone tells you nothing. **For this sample, network IOC sweeps fail completely.**

## Static identification

Detect It Easy on the sample:

```
File type:     PE64
Architecture:  AMD64, 64-bit, Console
Compiler:      Go (go1.25.3)
Language:      Go
Packer:        "Compressed or packed data [.zdebug_line]" — normal for Go
Size:          2.94 MiB
```

The "packer" flag is a false positive — Go binaries always carry compressed `.zdebug_*` DWARF sections. There is no genuine packing.

Three properties of the Go toolchain output matter for the investigation:

1. **Go 1.25.3** is a recent toolchain (Go 1.25 released August 2025). The binary is fresh.
2. **Symbols are not stripped.** The author did not pass `-s -w` to the linker. Every function in `main.*` retains its full name.
3. **DWARF debug info is intact.** The author did not pass `-trimpath`. Every function carries its compile-time source path.

Together these tell us the operator is inexperienced. Mature ransomware authors strip symbols and trimpath as a matter of course.

## Operator dev-machine leakage

Loading the binary into Ghidra and filtering the Symbol Tree to `main.` reveals the operator's function set:

```
main.main
main.ScanAndEncrypt
main.EncryptFile
main.ChangeWallpaper
main.IsSystemFile
main.IsSystemPath
```

The decompile pane of each function carries a header comment from Go's DWARF data:

```
Golang source: C:/Users/Martin/evil golang/ransom/main.go:191   (main.main)
Golang source: C:/Users/Martin/evil golang/ransom/main.go:108   (main.ScanAndEncrypt)
Golang source: C:/Users/Martin/evil golang/ransom/main.go:72    (main.EncryptFile)
```

The author's Windows username is `Martin`. The project lives in `C:/Users/Martin/evil golang/ransom/`. It is a single-file Go project (`main.go`). The file is at least 191 lines long.

This is compile-time metadata. It is hard to fake — a deliberate decoy would not include a folder name (`evil golang/ransom/`) that reads as a learner's edgy project naming. Combined with the other amateur-tier indicators, this reads as a real operator who didn't know to strip the binary.

`Martin` alone is a non-distinctive single-axis identifier. No second axis was recovered to anchor a named operator. GitHub and Sourcegraph searches for `"evil golang/ransom"`, `"decrypt2024@protonmail.com"`, and the verbatim ransom note text return zero matches. The source is not on any public git host indexed by either search.

## Execution flow

The decompile of `main.main` shows the operator's intended sequence:

1. Print banner to stdout
2. Call `crypto/rand.Read(32 bytes)` to generate a 32-byte key
3. Print `[+] Generated encryption key: %x...\n` (first 16 bytes hex)
4. **`os.WriteFile("decryption_key.fuckfbi", key, 0644)`** — write the key to the working directory
5. Read `%USERPROFILE%` six times
6. Build six target paths: `\Documents`, `\Pictures`, `\Downloads`, `\Desktop`, `\Videos`, `\Music`
7. For each path that exists, call `main.ScanAndEncrypt(path, key, 32)`
8. Call `main.ChangeWallpaper()`
9. `os.WriteFile("READ_ME_FBI.txt", ransom_note, 0644)`

Two design failures stand out.

**Step 4** drops the key to disk in plaintext before encryption begins. The file sits next to whatever directory the binary executes from. If the sample runs from `%USERPROFILE%\Downloads\tmpq7im985d.exe`, the key lands at `%USERPROFILE%\Downloads\decryption_key.fuckfbi`. Any victim who finds this file recovers all encrypted data for free.

**The hardcoded fallback key** appears at the same site:

```c
x->str = (char *)0x5f746c7561666564;      // "default_"
*(undefined8 *)((int)&x->str + 2) = 0x656b5f746c756166;   // "fault_ke"
*(undefined8 *)((int)&x->len + 2) = 0x3635343332315f79;   // "y_123456"
*(undefined8 *)((int)&x[1].str + 2) = 0x3433323130393837; // "78901234"
*(undefined8 *)((int)&x[1].len + 2) = 0x3231303938373635; // "56789012"
```

Decoded: a 32-byte ASCII fallback key beginning `default_fault_key_y_1234567890...`. This activates if `crypto/rand.Read` returns an error — rare, but if it ever fires, every file encrypted by that build is decryptable with a known constant.

## The encryption routine

The body of `main.EncryptFile`:

```c
[Var6 = runtime::runtime.makeslice(&uint8___Uint8_type, len, len);
y = 0;
while( true ) {
    if (len <= y) {
        // write encrypted output to <original>.fuckfbi, delete original
        ...
        return ...;
    }
    if (uStack0000000000000020 == 0) {
        runtime::runtime.panicdivide();
    }
    x = y % (int)uStack0000000000000020;     // x = byte index modulo keylen
    if (uStack0000000000000020 <= x) break;
    [Var6.array[y] = mVar7.~r0.array[y] ^ *(byte *)(iStack0000000000000018 + x);
    y = y + 1;
}
```

The core operation is one line:

```
ciphertext[y] = plaintext[y] ^ key[y % keylen]
```

That is **repeating-key XOR with a 32-byte pad**. Not AES. Not ChaCha. Not RC4. No IV. No authentication. No mode of operation. Just XOR.

This is undergraduate-tier crypto. Any file ≥32 bytes whose first bytes are predictable (file format magic numbers, common headers) leaks the entire key via known-plaintext attack:

- `.pdf` files start with `%PDF-` — five bytes of keystream recovered
- `.docx` / `.xlsx` files start with `PK\x03\x04` — four bytes
- `.jpg` / `.jpeg` files start with `\xFF\xD8\xFF\xE0` — four bytes
- `.png` files start with `\x89PNG\r\n\x1a\n` — eight bytes
- `.zip` archives start with `PK\x03\x04` — four bytes
- `.mp3` files often start with `ID3` — three bytes
- `.mp4` files have a known `ftyp` atom near the start

A victim with even one encrypted `.png` recovers eight bytes of the key. With three or four different file types, they recover the full 32-byte key without ever touching the dropped `decryption_key.fuckfbi` file.

## The AES dead-code finding

Running capa against the binary produces output that initially appears to contradict the XOR finding:

```
| Capability                                       | Namespace                            |
| encrypt data using AES (3 matches)               | data-manipulation/encryption/aes     |
| encrypt data using AES via x86 extensions (10)   | data-manipulation/encryption/aes     |
| decrypt data using AES via x86 extensions        | data-manipulation/encryption/aes     |
| reference AES constants (3 matches)              | data-manipulation/encryption/aes     |
| encrypt data using RC4 PRGA                      | data-manipulation/encryption/rc4     |
| encrypt data using Salsa20 or ChaCha             | data-manipulation/encryption/salsa20 |
| hash data using sha256 via x86 extensions        | data-manipulation/hashing/sha256     |
| authenticate HMAC                                | data-manipulation/hmac               |
```

Thirteen AES matches plus RC4, ChaCha, HMAC, SHA-256/384/512. On its face, this looks like a fully-equipped crypto malware.

It isn't.

Ghidra's Symbol Tree shows that every crypto symbol resides in Go's `crypto/internal/fips140/` namespace — the FIPS 140 internal infrastructure linked into every Go binary that imports any standard-library crypto package:

```
crypto/internal/fips140/aes.sbox0
crypto/internal/fips140/aes.sbox1
crypto/internal/fips140/aes.powx
crypto/internal/fips140/aes.supportsAES
crypto/internal/fips140/aes.td0
crypto/internal/fips140/aes.td1
crypto/internal/fips140/aes.td2
```

Right-clicking `aes.sbox0` and inspecting cross-references returns **36 inbound references, all from `crypto/internal/fips140/aes.*` internal callers**. Zero references from any `main.*` function. The same is true for `aes.sbox1`, the T-tables, and the RC4 and ChaCha symbols.

The AES infrastructure is linked but unreachable from the malware's logic. The most likely cause is a transitive import — the author called `crypto/rand` (visible in `main.main` for key generation), which in turn pulls in `crypto/internal/fips140/aes` for one of its supporting code paths. None of that infrastructure is invoked by `main.EncryptFile`.

**Capa output is automated and conservative. It correctly identifies the presence of AES code in the binary. It does not, and cannot, identify whether the AES code is reachable from the malware's logic.** An analyst trusting capa's output without validating against the call graph would document this sample as an AES ransomware. It is not. The actual encryption is the XOR loop above.

This is a cautionary finding in its own right. The same pattern almost certainly applies to other Go ransomware samples in the public corpus. Capability detection is a starting point, not a conclusion.

## The ransom note

The dropped file is `READ_ME_FBI.txt`, 766 bytes. Full text in [`analysis/ransom_note.txt`](analysis/ransom_note.txt). Key fields:

- **Contact**: `decrypt2024@protonmail.com`
- **Bitcoin address**: `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`
- **Ransom amount**: 0.5 BTC
- **Deadline**: 72 hours
- **Encrypted extension**: `.fuckfbi`
- **Key file to attach when contacting**: `decryption_key.fuckfbi`

The Bitcoin address is Satoshi Nakamoto's genesis-block address — the very first Bitcoin address ever created, holding the original 50-BTC coinbase reward. It is not a real cashout wallet. The operator either does not know what this address is (truly clueless), uses it as a placeholder for a build never finalized (WIP), or knows exactly what it is and is trolling.

The ransom note instructs victims to attach `decryption_key.fuckfbi` to the contact email. The operator's own instructions therefore confirm that the key file holds the decryption key.

The wallpaper image at `i.postimg.cc/HnfWbLDC/dwdwd.png` displays the text **"ooops, your files are encrypted!!"** on a black background. The misspelling (three o's, double exclamation) is stylized. The image was confirmed via Triage URLScan in a separate detonation with network egress enabled.

## Operator OPSEC posture

The operator's OPSEC is asymmetric.

**Contact channel** — solid. A single-purpose Proton address with no observable reuse. Have I Been Pwned returns no breach hits. Epieos returns no linked services. The email does not appear in any public git repository or paste site indexed by Sourcegraph.

**Development environment** — bad. The Go binary is unstripped. DWARF data is intact. The author's Windows username `Martin` and project path `C:/Users/Martin/evil golang/ransom/main.go` are embedded in every function. The fallback key is hardcoded ASCII. The ransom-note BTC address is a globally recognizable placeholder.

**Crypto** — incompetent. XOR pretending to be AES. Key written to disk before encryption begins. No key derivation. No IV. No authentication.

This profile fits a learner or hobbyist writing their first Go ransomware, not an active criminal operation. The binary is functional and would damage a victim's files if executed against unprotected user data, but every design decision points to a proof-of-concept or portfolio piece rather than a deployed campaign.

## Corpus coverage

As of 2026-05-24:

| Source | Coverage |
|---|---|
| VirusTotal | None |
| MalwareBazaar | None |
| ThreatFox | None |
| URLhaus | None |
| YARAify | None |
| ANY.RUN TI Lookup | None |
| Hunt.io C2 / malware datasets | None |
| Joe Sandbox public | None |
| GitHub Code Search (source path, ransom note, email, fallback key) | None |
| Sourcegraph (public code search) | None |
| Have I Been Pwned (email) | None |
| Epieos (email) | None |
| Public CTI vendors (Mandiant, CrowdStrike, Microsoft, Huntress, Sekoia, Recorded Future) | None |
| Removal-guide farms | PCRisk (generic content-farm page based on ransom note) |

The single public reference, PCRisk's removal guide, publishes Satoshi's genesis-block address as the ransom wallet without flagging it as such. This is consistent with their workflow: scrape ID Ransomware submissions, generate SEO pages, sell antivirus product affiliate links.

## Free decryptor

For any victim of this build who can still find the `decryption_key.fuckfbi` file on the encrypted machine, recovery is trivial. See [`decryptor/`](decryptor/).

The script reads the 32-byte key file and reverses the XOR. Runtime is milliseconds per file.

```python
key = open("decryption_key.fuckfbi", "rb").read()
enc = open("<file>.fuckfbi", "rb").read()
dec = bytes(b ^ key[i % len(key)] for i, b in enumerate(enc))
open("<file>", "wb").write(dec)
```

If the key file was deleted, the XOR can still be broken via known-plaintext attack on any file ≥32 bytes whose header is predictable. See [`decryptor/README.md`](decryptor/README.md) for the known-plaintext recovery procedure.

## Detection

See [`yara/fuckfbi.yar`](yara/fuckfbi.yar) for the YARA rule. It keys on:

- The unstripped Go source path string
- The `.fuckfbi` extension constant
- The ransom note opening
- The Proton contact email
- The hardcoded fallback key string
- The dropped key filename

The rule requires `PE` magic + four of the six strings. False-positive rate against the abuse.ch sample set was zero in spot checks.

## IOCs

See [`IOCs.md`](IOCs.md) for the full IOC bundle in plain markdown.

## File index

```
fuckfbi-ransomware/
├── README.md                    # this document
├── IOCs.md                      # hashes, paths, strings, addresses
├── decryptor/
│   ├── fuckfbi_decrypt.py       # free decryptor
│   └── README.md                # usage + known-plaintext recovery
├── yara/
│   └── fuckfbi.yar              # detection rule
└── analysis/
    ├── ransom_note.txt          # extracted ransom note
    └── pcap_summary.md          # network analysis findings
```

## License

This repository is published TLP:CLEAR. No formal license is applied. Use freely.

## Acknowledgements

Sample sourced from the public Triage corpus, sample ID [`260524-qz2ntsdz9q`](https://tria.ge/260524-qz2ntsdz9q). Static analysis performed in FLARE-VM. Dynamic analysis from the Triage detonation PCAP.

---

**Contact:** [github.com/yankywilson](https://github.com/yankywilson)
