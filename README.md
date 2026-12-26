# Backup integrity check (private R2 candidate)

**Private development candidate, not published and not licensed for redistribution.**  
A small, dependency-free Python tool for checking whether files copied to a backup still match a SHA-256 manifest. It is intended for ordinary, trusted directories on removable disks or local storage.

## Quick start
Python 3.12+ recommended. R2 checked on Windows Python 3.12.16 and 3.14.11: 20 passed, 1 skipped (symlink privilege unavailable; actual junction rejection passed). Linux Python 3.12.16: 20 passed, 1 skipped (Windows-only junction test). Total 60 passed, 3 platform-specific skips, 0 failures.

```bash
python integrity.py create /path/to/backup /path/outside/manifest.json
python integrity.py verify /path/to/backup /path/outside/manifest.json
python test_integrity.py
```

On Windows use ordinary quoted paths, e.g. `python integrity.py verify "D:\\Backup" "C:\\Manifests\\backup.json"`. Keep the manifest outside the scanned tree. Creation refuses to overwrite an existing manifest.

Exit codes: 0 — matched/created; 1 — missing, unexpected or modified file; 2 — error/unsafe input. No file is deleted or modified by verification. SHA-256 is streamed in 1 MiB chunks; relative paths and sizes are recorded in a deterministic JSON file. Empty directories are not tracked. Unknown fields and duplicate JSON keys are rejected; symbolic links/reparse points, traversal, reserved Windows names and case collisions are rejected. The manifest is limited to 32 MiB. A failed/interrupted creation can leave an incomplete manifest which must not be trusted.

## Security and limits
Use a trusted, quiescent tree under your own control. This is not a defence against a malicious concurrent filesystem actor or a forged manifest, nor a signature system, malware scanner, backup/create/restore tool, ACL audit or proof of recovery. No telemetry, network, credentials, accounts or third-party dependencies. Store a known-good manifest separately and verify a freshly restored snapshot. Paths can themselves reveal sensitive information: don't publish your manifest or real backups. For verified authenticity use your existing trusted signing/storage process.

## Maintenance proposal
- Publish only after owner rights and independent code/security review; select a license only after ownership clearance.
- Support standard-library Python, document the JSON schema and exit codes, test on current Windows and Linux.
- Request genuine feedback from people who actually need backup verification, triage real bug reports, maintain changelog and releases.
- Improve stable traversal and test large trees; compare against existing checksum utilities and avoid adding redundant features.
- Report actual maintenance and adoption, including zero if applicable. This is a new local candidate, not an established OSS project. No adoption, contributor count, users or ecosystem significance has been verified.
