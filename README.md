# cyberark-vault-dissector

Offline decryption toolkit for **CyberArk PAM (PrivateArk) Vault** data.

Given a copy of the Vault data directory (`PrivateArk\Safes\`) and the relevant
key material, `arkdissector` decrypts stored secrets **offline**, no running
Vault, no network. It reverse-engineers CyberArk's proprietary on-disk format and
custom crypto layer, and supports the different key-material scenarios a red team
or incident responder typically ends up with (including from a **Disaster
Recovery** vault, which holds a 1:1 copy of the same encrypted files).

Released alongside the talk **"CyberArk: Trusted by Many, Understood by Few."**
Tested against CyberArk PAM Self-Hosted **v12.6**.

> For authorized security testing, incident response, and research only.

## What it decrypts

| Target                                      | Needs                                   | Flags               |
| ------------------------------------------- | --------------------------------------- | ------------------- |
| Safe items (recovery path)                  | `recprv.key`                            | `-r`                |
| Safe items (server/DB path)                 | `server.key` + `vault_safes.ibd`/`.sql` | `-s` + `--ibd`/`-d` |
| Vault backups                               | `server.key` + `Backup.key`             | `-s -f -bk`         |
| `.pass` files (VaultUser / ReplicationUser) | `server.key`                            | `-s -p`             |
| `VaultEmergency.pass`                       | `recprv.key`                            | `-r -p`             |
| `Server.pvk`                                | `server.key`                            | `-s -k`             |

`server.key` and `recprv.key` are **two independent paths** to the same
plaintext: the recovery path needs no database, the server path reads the
encrypted SafeKey straight from the `vault_safes` InnoDB table.

## Install

With [pipx](https://pipx.pypa.io/): installs the `arkdissector` command in its own isolated environment:

```bash
pipx install git+https://github.com/synacktiv/cyberark-vault-dissector 
```

Then run it directly:

```bash
arkdissector -r recprv.key -i "<item>"
```

Or, without installing, just grab the dependencies and run the script:

```bash
pip install -r requirements.txt
python3 arkdissector.py -r recprv.key -i "<item>"
```

Dependencies: `pycryptodome`, `cryptography`, `impacket`.

## Usage

```bash
# Safe item via recovery key (no DB needed)
python3 arkdissector.py -r recprv.key -i "Safes/Data/NetworkOps/Root/<item>"

# Whole safe folder via recovery key
python3 arkdissector.py -r recprv.key -id Safes/Data/NetworkOps/Root

# Safe item via server key + direct InnoDB scan of the safe table
python3 arkdissector.py -s server.key --ibd vault_safes.ibd -i "Safes/Data/NetworkOps/Root/<item>"

# Safe item via server key + SQL dump (ibd2sql or mysqldump)
python3 arkdissector.py -s server.key -d vault_safes.sql -i "<item>"

# Vault backup
python3 arkdissector.py -s server.key -f dump.gz -bk Backup.key -o dump.decrypted.gz

# Password file
python3 arkdissector.py -s server.key -p VaultUser.pass

# Server private key
python3 arkdissector.py -s server.key -k Server.pvk
```

Run with no arguments for full help.

## Where the key material lives

On a Vault (Primary or DR) server, `dbparam.ini` points at the key files:

- `server.key` - wraps SafeKeys, `Backup.key`, and `.pass` files
- `Backup.key` - Backup Encryption Key (wraps per-backup session keys)
- `vault_safes.ibd` - the safe-key table (for the server/DB path)

## How it works (short version)

- Symmetric crypto is **AES-256-CBC** throughout.
- Persisted keys use a `VaultKeyBlock` = `version[4] + key[32] + zeros[44] + SHA1[20]`.
- Each safe item wraps its per-item key twice - under the SafeKey and under the
  RSA recovery public key - giving the two decrypt paths above.
- Backups wrap a per-backup session key under the BEK (from `Backup.key`); the
  correct key is confirmed via a SHA-1 header hash.


## Author & license

Mehdi Elyassa - [Synacktiv](https://synacktiv.com)
