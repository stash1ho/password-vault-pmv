<div align="center">

# password-vault-pmv

**Local encrypted password manager (`.pmv`) built with Argon2id, XChaCha20-Poly1305 AEAD, PySide6 GUI & CLI**

**English** · [Русский](README.ru.md)

[![CI](https://github.com/stash1ho/password-vault-pmv/actions/workflows/ci.yml/badge.svg)](https://github.com/stash1ho/password-vault-pmv/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Crypto](https://img.shields.io/badge/crypto-Argon2id%20%2B%20XChaCha20--Poly1305-0f766e)
![GUI](https://img.shields.io/badge/GUI-PySide6%20(Qt)-41CD52?logo=qt&logoColor=white)
![Tests](https://img.shields.io/badge/tests-15%20passing-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Features](#features) · [Quick Start](#quick-start) · [Cryptography & Format](#cryptography--pmv-format) · [Architecture](#architecture) · [Threat Model](#threat-model--limitations) · [Benchmarks](#benchmarks) · [Testing](#testing--ci)

</div>

---

`password-vault-pmv` stores all credentials inside a single self-contained, authenticated `.pmv` container. It provides both a **PySide6 (Qt) desktop GUI** (targeted at Linux) and a **minimal terminal CLI**, with no cloud dependencies and no plaintext secrets written to disk.

## Features

- **Modern Authenticated Cryptography (`PyNaCl`)** — derives the 256-bit vault key with **Argon2id** (`opslimit=2`, `memlimit=64 MiB` by default) and encrypts records using **XChaCha20-Poly1305 (AEAD)**.
- **Header Integrity (AAD)** — the entire 74-byte binary header is passed as Additional Authenticated Data, detecting any tampering with version, KDF parameters, salt, nonce, or length.
- **Safe Atomic Storage** — saves go through a temporary file with atomic replacement; an empty `.lock` file prevents concurrent writes from two instances.
- **Session & Clipboard Hygiene** — manual lock (`Ctrl+L`), configurable idle auto-lock (default: **5 minutes**), and automatic clipboard wipe after **20 seconds** (only if it still holds the copied secret).
- **Record Management & Search** — required title with optional URL, username, password, and notes; passwords stay hidden in the table and can be copied with one click; deletion requires confirmation.
- **Password Generator & Strength Check** — customizable length/character classes with entropy calculation and master password quality feedback (minimum **15 characters**).
- **Backup, Verification & Key Rotation** — create verified backups and rotate the master password with a fresh salt and key.

## Quick Start

### Desktop GUI (PySide6)

```bash
git clone https://github.com/stash1ho/password-vault-pmv.git
cd password-vault-pmv
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python gui.py
```

### Command-Line Interface

```bash
.venv/bin/python main.py --file vault.pmv init
.venv/bin/python main.py --file vault.pmv add
.venv/bin/python main.py --file vault.pmv list
.venv/bin/python main.py --file vault.pmv show 1
```

## Cryptography & `.pmv` Format

```mermaid
flowchart LR
  MP["Master Password (>= 15 chars)"] --> KDF["Argon2id (2 ops, 64 MiB)"]
  Salt["Random Salt (16 B)"] --> KDF
  KDF --> Key["Vault Key (32 B)"]
  Key --> AEAD["XChaCha20-Poly1305 AEAD"]
  Nonce["Random Nonce (24 B)"] --> AEAD
  Hdr["Header AAD (74 B)"] --> AEAD
  Plain["UTF-8 JSON Entries"] --> AEAD
  AEAD --> File["Atomic Write + .lock -> .pmv"]
```

<details>
<summary>Exact 74-byte binary header layout (<code>Struct("&lt;8sHHHIQ16s24sQ")</code>)</summary>

| Field | Type | Size | Notes |
| --- | --- | ---: | --- |
| `magic` | `8s` | 8 B | Fixed signature `PMVAULT1` |
| `version` | `H` | 2 B | Container format version (`1`) |
| `kdf_id` | `H` | 2 B | `1` = Argon2id |
| `aead_id` | `H` | 2 B | `1` = XChaCha20-Poly1305 |
| `opslimit` | `I` | 4 B | Validated range: `2..6` |
| `memlimit` | `Q` | 8 B | Validated range: `64..256 MiB` |
| `salt` | `16s` | 16 B | CSPRNG salt (`os.urandom`) |
| `nonce` | `24s` | 24 B | 192-bit XChaCha20 nonce |
| `ciphertext_len` | `Q` | 8 B | Exact byte length of ciphertext + Poly1305 tag |

- **Max container size:** `16 MiB` (`MAX_FILE_SIZE`).
- **Strict JSON decoding:** rejects duplicate keys (`object_pairs_hook=unique_fields`), unknown schema versions, and malformed records.
- **Legacy compatibility:** opens earlier list-based prototype containers and upgrades them on next save.

</details>

## Architecture

| File | Responsibility |
| --- | --- |
| `gui.py`, `dialogs.py` | Main Qt window, record/generator/password dialogs, idle lock, clipboard timer |
| `session.py` | Unlocked session lifecycle, CRUD operations, backup & master password rotation |
| `records.py` | Record schema, validation, stable IDs, search, and legacy upgrade |
| `vault.py` | Argon2id KDF, XChaCha20-Poly1305 AEAD, header validation, atomic writes, `.lock` |
| `generator.py` | CSPRNG password generator, entropy calculation, master password scoring |
| `main.py` | Minimal CLI (`init`, `add`, `list`, `show`) using hidden `getpass` input |
| `benchmark.py` | Reproducible latency/size benchmarks across record counts and Argon2id presets |
| `tests/` | Core crypto/storage tests (`test_vault.py`) and headless Qt GUI tests (`test_gui.py`) |

## Threat Model & Limitations

> [!NOTE]
> **Protected against:**
> - **Offline theft of `.pmv`:** entries and metadata are encrypted with XChaCha20-Poly1305; neither master password nor derived key is written to disk.
> - **Tampering or truncation:** Poly1305 verifies both ciphertext and the 74-byte header (`aad=header`).
> - **Brute-force attacks:** memory-hard Argon2id (64 MiB RAM per guess) combined with a 15-character minimum master password.
> - **Concurrent corruption:** exclusive `.lock` file plus temp-file atomic replace.

> [!WARNING]
> **Out of scope / honest limitations:**
> - Compromised OS, keyloggers, or malware running under the same user account.
> - On lock, references to plaintext records and keys are dropped, but CPython cannot guarantee physical zeroing of all memory copies.
> - Clipboard auto-clear does not purge entries already captured by third-party clipboard history managers.
> - Atomic file replacement does not guarantee durability against sudden power loss without filesystem `fsync` guarantees across all layers.
> - Forgotten master passwords cannot be recovered by design.

## Benchmarks

Measured via `benchmark.py` on `Linux x86_64`, `Python 3.14.10` (warmup: `2`, median of `7` runs):

**Scaling (`Argon2id: opslimit=2, memlimit=64 MiB`)**

| Entries | KDF (ms) | Open (ms) | Save (ms) | Search (ms) | File Size (bytes) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 62.94 | 64.11 | 0.87 | 0.08 | 22,495 |
| 1,000 | 62.02 | 70.24 | 6.10 | 0.78 | 225,895 |
| 10,000 | 54.36 | 133.10 | 55.47 | 7.37 | 2,277,895 |

**Argon2id Parameter Comparison (`1,000` entries)**

| `opslimit` | `memlimit` (MiB) | KDF (ms) | Open (ms) |
| ---: | ---: | ---: | ---: |
| 2 | 64 | 63.01 | 71.26 |
| 3 | 64 | 91.03 | 100.39 |
| 3 | 128 | 195.87 | 227.28 |
| 4 | 256 | 680.98 | 680.24 |

## Testing & CI

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python -m unittest discover -s tests -v
.venv/bin/python benchmark.py
```

- **15 automated tests** covering CRUD persistence, header/ciphertext tampering rejection, duplicate JSON key rejection, failed-save rollback safety, master password rotation & backup restore, legacy container migration, idle auto-lock, and clipboard auto-clear in Qt GUI.
- **GitHub Actions CI** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the full unit and offscreen Qt GUI test suite on every push to `main` and pull request.

## License

Released under the [MIT License](LICENSE).
