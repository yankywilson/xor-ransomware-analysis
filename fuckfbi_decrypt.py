#!/usr/bin/env python3
"""
FUCKFBI ransomware decryptor
yankywilson, May 2026
TLP:CLEAR

The FUCKFBI ransomware encrypts files with a 32-byte repeating-key XOR.
The malware writes the key to disk as `decryption_key.fuckfbi` in its
working directory BEFORE encryption begins. If you can find this file
on the infected machine, recovery is trivial.

Usage:
    python3 fuckfbi_decrypt.py <key_file> <encrypted_file_or_dir>

Examples:
    # Single file
    python3 fuckfbi_decrypt.py decryption_key.fuckfbi report.pdf.fuckfbi

    # Whole directory tree
    python3 fuckfbi_decrypt.py decryption_key.fuckfbi C:\\Users\\victim\\Documents

If the key file is missing, see README.md for the known-plaintext recovery
procedure. Any encrypted file >= 32 bytes with a predictable header
(PDF, PNG, JPG, DOCX, ZIP) leaks the full key.
"""
import os
import sys


ENCRYPTED_EXT = ".fuckfbi"


def xor_decrypt(data: bytes, key: bytes) -> bytes:
    keylen = len(key)
    return bytes(b ^ key[i % keylen] for i, b in enumerate(data))


def decrypt_file(path: str, key: bytes) -> bool:
    if not path.endswith(ENCRYPTED_EXT):
        return False
    try:
        with open(path, "rb") as f:
            enc = f.read()
    except OSError as e:
        print(f"[-] Could not read {path}: {e}")
        return False

    dec = xor_decrypt(enc, key)
    out_path = path[: -len(ENCRYPTED_EXT)]

    try:
        with open(out_path, "wb") as f:
            f.write(dec)
    except OSError as e:
        print(f"[-] Could not write {out_path}: {e}")
        return False

    print(f"[+] Decrypted: {path} -> {out_path}")
    return True


def decrypt_tree(root: str, key: bytes) -> int:
    count = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if name.endswith(ENCRYPTED_EXT):
                if decrypt_file(os.path.join(dirpath, name), key):
                    count += 1
    return count


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2

    key_path, target = sys.argv[1], sys.argv[2]

    try:
        with open(key_path, "rb") as f:
            key = f.read()
    except OSError as e:
        print(f"[-] Could not read key file {key_path}: {e}")
        return 1

    if len(key) != 32:
        print(f"[!] Warning: key is {len(key)} bytes, expected 32. Proceeding anyway.")

    if os.path.isdir(target):
        count = decrypt_tree(target, key)
        print(f"\n[+] Done. Decrypted {count} files under {target}")
    elif os.path.isfile(target):
        decrypt_file(target, key)
    else:
        print(f"[-] Target not found: {target}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
