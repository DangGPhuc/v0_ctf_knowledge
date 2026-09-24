# Artifact Graph Knowledge Model

## Overview

In complex CTF challenges (especially within Forensics, Reverse Engineering, Malware analysis, Web client assets, and multi-stage Misc tasks), challenges rarely consist of a single standalone target file. Instead, challenges manifest as deeply nested, transformed, or dynamically unpacked execution pipelines.

Representing the problem space as a flat list of directory files causes autonomous solvers to lose contextual provenance, analyze decoy loader scripts instead of payload sinks, and fail to track data lineage across transformations.

The **Artifact Graph Model** formalizes challenges as a Directed Acyclic Graph (DAG) of typed forensic and software artifacts linked by operational transformations.

---

## 1. Graph Semantics

### Nodes: Artifact Nodes
An artifact node represents any distinct data blob, container, script, or compiled unit encountered during the analysis lifecycle.

| Node Property | Type | Description |
|---|---|---|
| `artifact_id` | `string` | Unique identifier within the solving session (e.g., `art_disk_01`, `art_shcode_03`). |
| `type` | `string` | Canonical artifact type (e.g., `disk-image`, `pcap`, `lnk`, `powershell`, `pe-dotnet`, `native-elf`, `shellcode`, `sqlite-db`, `memory-dump`). |
| `path` | `string` | Relative path to local disk or cache location. |
| `hash` | `string` | Cryptographic SHA-256 fingerprint for deduplication and integrity. |
| `parent` | `string` | Parent `artifact_id` from which this object was derived (null for root challenge attachment). |
| `created_by_operation` | `string` | The exact operational transformation that materialized this node. |
| `observed_properties` | `object` | Extracted metadata (architecture, endianness, entropy, export symbols, compiler). |
| `confidence` | `string` | Epistemic certainty level (`confirmed`, `inferred`, `speculative`). |
| `executor_owner` | `string` | Agent or subagent ID currently maintaining analysis lock on the artifact. |

### Edges: Operational Transitions
Edges represent directed causal operations performed by analysis tooling or embedded challenge mechanisms to produce child artifacts from parent artifacts.

| Edge Verb | Description | Example |
|---|---|---|
| `extracts` | Carving or extracting embedded files from a container or archive. | `zip -> py_script`, `pcap -> carved_stream` |
| `decrypts` | Cryptographic inversion producing cleartext from ciphertext. | `enc_blob -> clear_payload (AES-CBC)` |
| `decompresses` | Reversible compression unwrapping. | `gzip_stream -> tar_archive` |
| `loads` | Dynamic linking, import resolution, or memory mapping. | `dotnet_exe -> native_c_library` |
| `executes` | Process execution or script invocation spawning a secondary runtime. | `lnk_shortcut -> powershell_runner` |
| `downloads` | Staged network retrieval fetching remote payload. | `stager -> remote_dll` |
| `embeds` | Identifying static resource or payload embedded within parent binary. | `pe_binary -> embedded_rsrc` |
| `generates` | Compilation, code generation, or state output. | `z3_script -> flag_candidate` |
| `transforms` | Format conversion, transpilations, or disassembly. | `wasm_module -> wat_text` |

---

## 2. Why the Artifact Graph is Superior to Flat File Lists

### A. Forensics & Incident Response
In intrusion triage, a single 10GB disk image contains thousands of files. A flat listing produces cognitive overload. The artifact graph captures the explicit attack chain:
$$\text{Disk Image} \xrightarrow{\text{extracts}} \text{LNK} \xrightarrow{\text{executes}} \text{PowerShell} \xrightarrow{\text{decompresses}} \text{Injected DLL} \xrightarrow{\text{extracts}} \text{C2 Config}$$
The solver evaluates only nodes along the causal path of compromise, ignoring background OS noise.

### B. Multi-Tier Reverse Engineering
In modern packers or native wrappers (e.g., Python PyInstaller, Electron, Go plugins), the challenge attachment is merely a runtime engine. The artifact graph records:
$$\text{PyInstaller ELF} \xrightarrow{\text{extracts}} \text{Bytecode .pyc} \xrightarrow{\text{decompiles}} \text{Python AST} \xrightarrow{\text{loads}} \text{Native C++ Shared Object}$$
The solver recognizes that the verification sink resides in the leaf C++ shared object rather than wasting hours reverse-engineering the standard PyInstaller bootloader.

### C. Web Client-Side Protocol Reversal
Modern web challenges often ship compiled client logic (e.g., WebAssembly, obfuscated React bundles, Chrome extensions). The artifact graph tracks:
$$\text{Web HTML} \xrightarrow{\text{extracts}} \text{Bundle JS} \xrightarrow{\text{extracts}} \text{WASM Module} \xrightarrow{\text{transforms}} \text{Linear Memory Verification Sink}$$
Allowing autonomous routing to target the WASM verification algorithm directly.

---

## 3. Solver Consumption Rules

1. **Leaf Priority**: Exploitation and inversion efforts must focus on terminal leaf nodes (nodes with out-degree = 0) unless an intermediate loader contains the target decryption key.
2. **Provenance Traceability**: When an exploit succeeds or fails, trace back up the edge graph to identify which parent operation made an invalid assumption (e.g., wrong decompression algorithm or corrupted IV).
3. **Branch Pruning**: When a branch is confirmed to be standard runtime library code (e.g., standard Python runtime, system libc), mark the node as `benign_runtime` and prune all subsequent analysis on that sub-tree.
