# Forensics Category Operational Playbook (SOP)

This document defines the standard operating procedure for digital forensics CTF challenges.

---

## 1. Core Operating Principle

```text
MAGIC BYTES & TIMELINE ANALYSIS PRECEDE EXHAUSTIVE CARVING
CROSS-ARTIFACT CORRELATION DETERMINES PROVABLE TRUTH
v0 OWNS VERIFICATION
```

Never blindly run heavy carving tools across large multi-gigabyte disk or memory images before performing rapid header triage, metadata inspection, and artifact correlation.

---

## 2. Reconnaissance & Discriminating Checks Order

Always execute checks in strict order:

```text
File Signature & Header Sanity (file, xxd, binwalk)
    ↓
Header Corruption Check (Magic bytes mismatch, PNG IHDR dimensions, ZIP central directory)
    ↓
Metadata & Exif Inspection (exiftool, strings, pdfinfo)
    ↓
Artifact Domain Classification (Network PCAP, Memory Dump, Disk / VM Image, Stego Image/Audio)
    ↓
Domain-Specific Analysis (Wireshark/tshark, Volatility 3, FTK Imager/Autopsy, zsteg/stegseek)
    ↓
Cross-Artifact Correlation (Correlate network IP with process ID, registry hive with event log)
    ↓
Deterministic Reconstruction & Flag Extraction
```

### Domain-Specific Triage Matrix

| Forensic Domain | Cheap Discriminating Check | Tool Route | Primary Extraction Method |
| :--- | :--- | :--- | :--- |
| **Network PCAP** | Protocol hierarchy: `tshark -r file.pcap -qz io,phs` | `tshark`, `wireshark` | Extract credentials (HTTP/FTP/Telnet), reconstruct streams, reassemble DNS exfil queries |
| **Memory Dump** | Identify OS profile: `vol -f mem.raw windows.info` | `volatility3` | Scan processes (`pslist`, `pstree`), dump suspicious binaries (`malfind`, `dumpfiles`), extract LSASS |
| **Disk Image (.ad1, .vmdk, .vhdk)** | Partition table and filesystem structure | FTK Imager, `7z`, `guestfish` | Carve deleted files; inspect `%TEMP%`, `AppData\Packages`, BitLocker keys, NTUSER.DAT registry |
| **Windows Artifacts** | EVTX event logs, Registry hives, Prefetch files | `EvtxECmd`, `RECmd`, `PECmd` | Correlate user logon events (4624), process execution (4688), run keys |
| **Steganography (Image)** | File extension vs magic bytes; visual artifacts | `zsteg`, `stegseek`, `binwalk` | Check LSB planes, trailing overlay data, color palette hex mapping, corrupt chunk CRC |
| **Steganography (Audio)** | Audio waveform / frequency spectrum anomalies | `sonic-visualiser`, Audacity | Spectrogram view (linear/log frequency); DTMF tones decoder |

---

## 3. Hypothesis Generation & Pruning Protocol

1. **Check for File Signature Mismatches**:
   - Check if a `.png` file starts with `\xFF\xD8\xFF` (JPEG) or `.jpg` has a PK header (ZIP).
   - If corrupted headers prevent opening, inspect first 16 bytes against standard file magic numbers.
2. **DNS Exfiltration Recognition**:
   - In network captures with thousands of distinct high-entropy subdomains (e.g. `1.a4f8.exfil.domain.com`), formulate DNS exfiltration hypothesis.
   - Extract subdomain labels, sort by sequence number, and decode payload.
3. **Windows Application Data Triage**:
   - For BitLocker or password-protected archives, check local application state in `Users\<user>\AppData\Packages\` (ChatGPT conversations, Simplenote notes) and `%TEMP%` (e.g., VMware drag-and-drop artifacts `secret.zip`).

---

## 4. Local Verification Standard

- Reconstructed files (carved documents, extracted zip archives, reassembled streams) must pass checksum or format validation (`unzip -t`, `tar -tvf`, `pdfinfo`).
- Cross-verify extracted credentials or data against at least two independent forensic artifacts.

---

## 5. Failure Modes & Recovery Actions

| Failure Mode | Diagnosis | Recovery Action |
| :--- | :--- | :--- |
| **Corrupted PNG Image Won't Render** | CRC mismatch or invalid IHDR width/height. | Recalculate CRC using Python `zlib.crc32` or repair IHDR chunk dimensions. |
| **Volatility 3 Missing Symbols** | Symbol table lookup fails for custom kernel or Windows build. | Download matching ISF symbols or build symbol table with `dwarf2json`. |
| **DNS Reassembly Out of Order** | Decoded file corrupt due to out-of-order UDP query packets. | Parse sequence index prefix from each query and sort before concatenation. |
| **Stegseek Wordlist Exhaustion** | Dictionary attack on password-protected steg file fails. | Search accompanying challenge files/notes for challenge-specific passphrase. |

---

## 6. Anti-Patterns to Avoid

- **Blind File Carving**: Running `foremost` or `scalpel` on a 50GB disk dump without targeting specific sectors or time windows.
- **Ignoring Protocol Streams**: Manually inspecting thousands of packets instead of using Wireshark "Follow TCP Stream".
- **Overlooking Application Cache**: Focusing solely on SAM/SYSTEM registry hives while ignoring browser/app session stores in `AppData`.
