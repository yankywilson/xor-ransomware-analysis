# FUCKFBI decryptor

A free decryptor for files encrypted by the FUCKFBI ransomware.

## How FUCKFBI encrypts files

The malware generates a 32-byte random key via Go's `crypto/rand.Read`, then **writes that key to disk in plaintext as `decryption_key.fuckfbi` in its working directory** before any encryption begins. Each target file is then encrypted with a repeating-key XOR against this 32-byte pad. The encrypted output is written with a `.fuckfbi` extension and the original file is deleted.

Because the key sits on disk after the attack completes, free recovery is possible as long as the file is still findable on the infected machine. The malware's own ransom note (`READ_ME_FBI.txt`) tells victims to attach `decryption_key.fuckfbi` to the contact email — confirming the role of that file.

## Quick start

```bash
# Recover one file
python3 fuckfbi_decrypt.py decryption_key.fuckfbi report.pdf.fuckfbi

# Recover an entire directory tree
python3 fuckfbi_decrypt.py decryption_key.fuckfbi C:\Users\victim\Documents
```

The decryptor reads the key file, walks the target (file or directory), reverses the XOR on every file with a `.fuckfbi` extension, and writes the plaintext to the original filename.

## Where the key file lives

The malware drops `decryption_key.fuckfbi` in whatever directory the binary executes from. Common locations:

- `%USERPROFILE%\Downloads\decryption_key.fuckfbi` (if the user double-clicked from Downloads)
- `%USERPROFILE%\Desktop\decryption_key.fuckfbi`
- `%TEMP%\decryption_key.fuckfbi`
- The current working directory of whatever process launched the binary

If you don't see it, search the whole drive:

```powershell
Get-ChildItem -Path C:\ -Recurse -Filter "decryption_key.fuckfbi" -ErrorAction SilentlyContinue
```

```bash
find / -name "decryption_key.fuckfbi" 2>/dev/null
```

## If the key file is missing

The encryption is repeating-key XOR with a 32-byte pad. The key can still be recovered via **known-plaintext attack** on any encrypted file ≥32 bytes whose first bytes are predictable.

Common file headers that leak keystream:

| File type | Known header | Bytes recovered |
|---|---|---|
| PNG | `89 50 4E 47 0D 0A 1A 0A` | 8 |
| PDF | `25 50 44 46 2D` (`%PDF-`) | 5 |
| JPEG | `FF D8 FF E0` | 4 |
| ZIP / DOCX / XLSX / PPTX | `50 4B 03 04` (`PK\x03\x04`) | 4 |
| GIF | `47 49 46 38 39 61` (`GIF89a`) | 6 |
| MP3 | `49 44 33` (`ID3`) | 3 |
| RAR | `52 61 72 21 1A 07` | 6 |

To recover the full 32-byte key:

1. Identify several `.fuckfbi` files whose original extensions you can guess from filename (e.g. `vacation.png.fuckfbi`, `taxes.pdf.fuckfbi`, `resume.docx.fuckfbi`)
2. For each file, XOR the encrypted bytes against the known header to recover keystream bytes for that offset range
3. Because the key repeats every 32 bytes, the recovered keystream bytes at offsets 0..N can also be used to decrypt bytes at offsets 32..32+N, 64..64+N, etc.
4. Three or four different file types typically recover the full 32-byte key with high confidence

A second helper script for this attack will be added if there's demand. Open an issue.

## What the decryptor does NOT do

- It does not pay the ransom
- It does not contact the operator
- It does not modify the encrypted files (it writes the plaintext to a new file with the original extension; the `.fuckfbi` file remains)
- It does not require admin / root privileges

## Verification

Sample test workflow on a non-infected machine:

```bash
# Simulate the malware
echo "Hello World" > test.txt
python3 -c "
import os
key = os.urandom(32)
open('decryption_key.fuckfbi', 'wb').write(key)
data = open('test.txt', 'rb').read()
enc = bytes(b ^ key[i % 32] for i, b in enumerate(data))
open('test.txt.fuckfbi', 'wb').write(enc)
os.remove('test.txt')
"

# Recover
python3 fuckfbi_decrypt.py decryption_key.fuckfbi test.txt.fuckfbi
cat test.txt   # -> "Hello World"
```

## Tested against

- Sample SHA-256: `d930945fa5d91245a39b6d0fd9710a5c4181493f2249bc548fc43e038be13e7a`
- Triage sample ID: `260524-qz2ntsdz9q`

Other FUCKFBI variants with the same XOR routine should also decrypt with this tool. Future variants that switch to real AES will not.

## License

TLP:CLEAR, no formal license. Use freely.

## Contact

[github.com/yankywilson](https://github.com/yankywilson)
