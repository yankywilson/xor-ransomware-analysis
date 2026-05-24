// FUCKFBI Go ransomware detection rule
// yankywilson, May 2026
// TLP:CLEAR
// Reference: https://github.com/yankywilson/fuckfbi-ransomware

rule FUCKFBI_Go_Ransomware
{
    meta:
        author      = "yankywilson"
        description = "Detects FUCKFBI Go-compiled ransomware by operator 'Martin'. XOR-based, drops decryption key to disk."
        date        = "2026-05-24"
        version     = "1.0"
        tlp         = "CLEAR"
        reference   = "https://github.com/yankywilson/fuckfbi-ransomware"
        sample_sha256 = "d930945fa5d91245a39b6d0fd9710a5c4181493f2249bc548fc43e038be13e7a"

    strings:
        // Operator's Go source path (compile-time DWARF artifact)
        $src_path     = "C:/Users/Martin/evil golang/ransom/main.go" ascii

        // Distinctive filename and extension constants
        $keyfile      = "decryption_key.fuckfbi" ascii
        $ext          = ".fuckfbi" ascii

        // Ransom note opening line
        $note_open    = "YOUR PERSONAL FILES HAVE BEEN ENCRYPTED!" ascii

        // Operator contact email
        $email        = "decrypt2024@protonmail.com" ascii

        // Hardcoded fallback key (activates only on crypto/rand failure)
        $fallback_key = "default_fault_key" ascii

        // Ransom note filename
        $note_file    = "READ_ME_FBI.txt" ascii

        // Operator's log-message format strings
        $log_genkey   = "[+] Generated encryption key:" ascii
        $log_enc      = "[+] Encrypted: %s -> %s" ascii

    condition:
        // Windows PE file
        uint16(0) == 0x5A4D
        and filesize < 10MB
        and (
            // The source path is unique enough to single-string on
            $src_path
            or
            // Or any four of the operator's distinctive constants
            4 of ($keyfile, $ext, $note_open, $email, $fallback_key, $note_file, $log_genkey, $log_enc)
        )
}


rule FUCKFBI_Ransom_Note
{
    meta:
        author      = "yankywilson"
        description = "Detects FUCKFBI ransom note (READ_ME_FBI.txt) by content"
        date        = "2026-05-24"
        version     = "1.0"
        tlp         = "CLEAR"
        reference   = "https://github.com/yankywilson/fuckfbi-ransomware"

    strings:
        $a = "YOUR PERSONAL FILES HAVE BEEN ENCRYPTED!" ascii
        $b = "File extensions changed to .fuckfbi" ascii
        $c = "decrypt2024@protonmail.com" ascii
        $d = "decryption_key.fuckfbi" ascii
        $e = "Send 0.5 Bitcoin to:" ascii
        $f = "Extension: .fuckfbi" ascii

    condition:
        filesize < 4KB
        and 4 of them
}


rule FUCKFBI_Key_File
{
    meta:
        author      = "yankywilson"
        description = "Detects the FUCKFBI decryption-key drop file (decryption_key.fuckfbi). Filename-based; content is 32 raw random bytes."
        date        = "2026-05-24"
        version     = "1.0"
        tlp         = "CLEAR"
        note        = "Match this rule on filename. Content is uniform random; no content signature is possible."
        reference   = "https://github.com/yankywilson/fuckfbi-ransomware"

    condition:
        // 32 bytes of random data, exactly. Filename-driven rule (use with `yara -n decryption_key.fuckfbi`).
        filesize == 32
}
