# HisnVault

**Your Digital Fortress for Every Password.**  
**حصنك الرقمي لكل كلمة مرور**

HisnVault is an offline desktop password manager built with Python, CustomTkinter, and SQLite.

> **Academic Project Notice:** This application was developed as a university cryptography project for educational and demonstration purposes. It has not undergone an independent security audit and is not intended to replace a production, externally audited password manager for critical accounts.

---

## Implemented Features

- **Mandatory 3-Step First-Run Setup**
  1. Create a Master Password (minimum 10 characters and a strength score of at least 45/100) with an optional profile label.
  2. Link an offline TOTP authenticator app (such as Google Authenticator or Authy) by scanning a generated QR code or copying the Base32 setup key, then verify with a live 6-digit code.
  3. View, copy, or export 5 numbered one-time recovery codes (`HisnVault-Recovery-Codes.txt`) and confirm offline backup before entering the vault.
- **Vault Organization & Session Protection**
  - Categories: `Passwords`, `Secure Notes`, and `Wi-Fi & Apps`, plus `All Items` and `Favorites`.
  - Grid and List layouts, live search (title, username, URL, category), sorting (`Name (A-Z)`, `Recently Updated`, `Weakest First`), favorite starring, and per-entry timestamps (`Created`, `Last Updated`, and `Password Changed`).
  - One-click secret copying with automatic clipboard clearing after 30 seconds.
  - Configurable inactivity auto-lock timer (default 15 minutes; adjustable from 1 to 240 minutes) with a live countdown in the top bar. Locking closes all open dialogs, clears the clipboard, and clears the in-memory vault key and decrypted entries.
- **Custom Icons & Offline Brand Badges**
  - Optional per-entry custom icon upload (`.png`, `.jpg`, `.jpeg`, `.webp`, `.ico`, `.bmp`), center-cropped and resized locally to a 64x64 rounded PNG and stored as Base64 in SQLite.
  - Zero-network monogram badges generated offline when no custom icon is set.
- **CSPRNG Password Generator**
  - Dedicated Password Generator view (8–64 characters, default 18) and an inline 16-character quick-generate button inside the Add/Edit Credential dialog.
  - Uses Python's `secrets` module (`secrets.choice` and `secrets.SystemRandom().shuffle`), guarantees at least one character from each enabled character class (uppercase, lowercase, digits, symbols), and optionally excludes ambiguous characters (`0`, `O`, `1`, `l`, `I`).
- **Password Strength Meter & Offline Security Health Audit**
  - Real-time 0–100 strength score, estimated effective entropy (bits), offline crack-time hint, built-in common-password blocklist, and 4-character sequential pattern detection.
  - Security Health dashboard with an overall health percentage badge in the sidebar, summary KPIs (`Overall Health`, `Strong / Good`, `Weak Passwords`, `Reused Passwords`), and lists of weak (`score < 65`), reused, and outdated (`> 365 days`) entries with direct `Fix Password` buttons.
- **Appearance & Bilingual Interface**
  - Persisted **Light Mode** and **Night Mode** themes switchable in **Settings → General**.
  - Persisted **English / Arabic (`العربية`)** UI language toggle in **Settings → General**.
- **Encrypted `.hisnvault` Backups**
  - Export all vault credentials into a self-contained `.hisnvault` JSON file encrypted with Argon2id and AES-256-GCM.
  - Supports two protection modes: an existing unused Recovery Code (verified without consuming it, with a non-secret slot hint saved in the file header) or a custom backup passphrase (minimum 8 characters).
  - Importing reads and displays the file's key hint before decryption, skips duplicate entries matching `title` and `username` (case-insensitive), and re-encrypts imported records under the active vault key.

---

## Cryptographic Design

### 1. Argon2id Authentication & Separate Key Derivation (`hisnvault/crypto/kdf.py`)
- Uses `argon2-cffi` with **Argon2id** (RFC 9106):
  - Master password auth hashing and KEK derivation: `time_cost = 3`, `memory_cost = 65536` (64 MiB), `parallelism = 4`, `hash_len = 32` (256-bit), `salt_len = 16` (128-bit CSPRNG salt).
  - Recovery code verification hashing: `time_cost = 2`, `memory_cost = 16384` (16 MiB), `parallelism = 2`, 32-byte hash, 16-byte salt (after uppercasing and stripping spaces/hyphens).
- **Key/Hash Separation:** The stored `master_password_hash` and the key-derivation `kdf_salt` use distinct random salts and separate Argon2id calls. Reading the authentication hash from `hisnvault.db` never yields the vault encryption key.

### 2. Envelope Encryption & DEK Wrapping (`hisnvault/storage/database.py`)
- Upon vault initialization, a random 256-bit **Data Encryption Key (DEK)** (`os.urandom(32)`) is generated.
- The DEK is encrypted (wrapped) under the Master KEK derived from the master password (`AAD = "vault_meta:wrapped_dek"`).
- Each of the 5 one-time recovery codes also wraps a copy of the DEK using its own random 128-bit `rec_salt` and Argon2id-derived KEK (`AAD = "recovery:<slot_index>:dek"`).
- Rotating the master password re-wraps the existing DEK under a new authentication hash and KDF salt (legacy v1 vaults without `wrapped_dek_enc` are automatically migrated to DEK wrapping on master password rotation).

### 3. AES-256-GCM with Per-Row AAD (`hisnvault/crypto/cipher.py`)
- Uses `cryptography`'s `AESGCM` (NIST SP 800-38D) with a 256-bit key, a fresh 96-bit (12-byte) CSPRNG nonce per encryption/update, and a 128-bit (16-byte) authentication tag.
- Wire format: `Base64(0x01 || 12-byte nonce || ciphertext || 16-byte tag)`.
- Context-specific Associated Authenticated Data (AAD) binds each ciphertext to its record and field to detect tampering or row/column swapping:
  - Credential password: `cred:<record_uid>:password`
  - Credential notes: `cred:<record_uid>:notes`
  - TOTP secret: `vault_meta:totp_secret`
  - Master-wrapped DEK: `vault_meta:wrapped_dek`
  - Recovery-wrapped DEK: `recovery:<slot_index>:dek`
  - Encrypted backups: `hisnvault-backup-v1:<key_mode>:<recovery_slot>`
- **Storage scope:** `password_enc`, `notes_enc`, `totp_secret_enc`, and wrapped DEKs are stored encrypted in SQLite (`hisnvault.db`). Entry metadata used for local display, filtering, and search (`title`, `username`, `url`, `category`, `is_favorite`, `custom_icon`, timestamps) is stored in plaintext SQLite columns.

### 4. Mandatory Offline TOTP 2FA & 5 Recovery Codes (`hisnvault/crypto/totp.py`)
- Generates a 160-bit Base32 secret (`pyotp.random_base32()`) and `otpauth://` provisioning URI (RFC 6238, 6-digit codes, 30-second period, verified with `valid_window=1` for ±1 time step of clock drift).
- Generates 5 single-use recovery codes (`XXXX-XXXX-XXXX` from an unambiguous 31-character alphabet excluding `0, O, 1, I, L`).
- Recovery codes can be used either to bypass step-2 TOTP login or to reset a forgotten master password (unwrapping the DEK and re-wrapping it under a new master password, then marking the code used).
- Re-configuring 2FA in **Settings → Security & 2FA** replaces the encrypted TOTP secret and issues 5 fresh recovery codes.

### 5. Persistent Rate Limiting & Recovery Reset (`hisnvault/storage/database.py`, `hisnvault/ui/auth_view.py`)
- Failed master password attempts (`failed_attempts`), lockout expiry (`lockout_until`), `lockout_count`, and `post_lockout_fails` are stored in SQLite so closing and reopening the app cannot bypass lockout.
- After **5 consecutive failed master password attempts**, login is locked for a configurable **5–10 minutes** (default 5 minutes) with a live countdown.
- After a lockout has occurred, another failed login attempt surfaces the **Forgot master password? Reset with Recovery Code** flow.

---

## Project Structure

```text
HisnVault/
├── main.py                       # Application entry point
├── requirements.txt              # Python dependencies
├── assets/                       # Application logo and window icons (.png, .ico)
├── hisnvault/
│   ├── config.py                 # Themes, defaults, and cross-platform font helpers
│   ├── i18n.py                   # English / Arabic string catalog
│   ├── crypto/
│   │   ├── kdf.py                # Argon2id hashing and key derivation
│   │   ├── cipher.py             # AES-256-GCM encryption and .hisnvault backups
│   │   ├── totp.py               # Offline TOTP 2FA, QR rendering, and recovery codes
│   │   └── password_tools.py     # CSPRNG generator, strength analyzer, vault auditor
│   ├── storage/
│   │   └── database.py           # Encrypted SQLite persistence and rate limiting
│   └── ui/
│       ├── auth_view.py          # Setup wizard, 2FA login, lockout, recovery reset
│       ├── main_window.py        # Dashboard, Security Health, Password Generator
│       ├── dialogs.py            # Add/Edit, Details, and Settings modals
│       └── theme.py              # Custom icons, offline badges, strength meter widget
└── scripts/
    ├── windows/                  # 1_setup.bat, 2_run_hisnvault.bat, 3_check_updates.bat
    ├── macos/                    # 1_setup.command, 2_run_hisnvault.command, 3_check_updates.command
    └── linux/                    # 1_setup.sh, 2_run_hisnvault.sh, 3_check_updates.sh
```

---

## Setup & Usage

### Prerequisites
- **Python 3** with `venv` and `tkinter` support.
- Dependencies (installed automatically into `.venv/` by the setup scripts): `customtkinter`, `argon2-cffi`, `cryptography`, `pyotp`, `qrcode`, and `Pillow` (see `requirements.txt`).

### Windows (`scripts/windows/`)
1. **First-time setup:** Double-click `scripts/windows/1_setup.bat` (or run it from Command Prompt). It detects `python` or `py -3`, creates `.venv/`, upgrades `pip`, and installs `requirements.txt`.
2. **Launch HisnVault:** Double-click `scripts/windows/2_run_hisnvault.bat` (starts `main.py` using `.venv\Scripts\pythonw.exe`).
3. **Check for updates:** Double-click `scripts/windows/3_check_updates.bat` to check for Git commits (if cloned via Git) and outdated Python packages, with an interactive prompt before applying updates (`hisnvault.db` is untouched).

### macOS (`scripts/macos/`)
> If you use Homebrew Python and Tkinter is missing, install it with `brew install python-tk` (or use the official Python macOS installer).

1. **First-time setup:** Double-click `scripts/macos/1_setup.command` in Finder, or run:
   ```bash
   ./scripts/macos/1_setup.command
   ```
2. **Launch HisnVault:** Double-click `scripts/macos/2_run_hisnvault.command`, or run:
   ```bash
   ./scripts/macos/2_run_hisnvault.command
   ```
3. **Check for updates:** Double-click `scripts/macos/3_check_updates.command`, or run:
   ```bash
   ./scripts/macos/3_check_updates.command
   ```
*(If macOS blocks a downloaded `.command` file, right-click it → **Open**, or ensure execute permission with `chmod +x scripts/macos/*.command`.)*

### Linux (`scripts/linux/`)
Ensure Python 3, `venv`, and Tkinter are installed (for example, on Debian/Ubuntu: `sudo apt install python3 python3-venv python3-tk`; on Fedora: `sudo dnf install python3-tkinter`).

1. **First-time setup:**
   ```bash
   ./scripts/linux/1_setup.sh
   ```
2. **Launch HisnVault:**
   ```bash
   ./scripts/linux/2_run_hisnvault.sh
   ```
3. **Check for updates:**
   ```bash
   ./scripts/linux/3_check_updates.sh
   ```

### Manual Run (Any Platform)
```bash
python3 -m venv .venv
# Activate .venv, then:
pip install -r requirements.txt
python main.py
```
