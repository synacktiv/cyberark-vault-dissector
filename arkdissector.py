#!/usr/bin/env python3
"""
arkdissector - CyberArk Vault offline decryption toolkit.

Decrypts PrivateArk Vault secrets offline from a copy of the Vault data dir plus
key material: Safe items (recprv.key, or server.key + the SafeKey selected by the
item's SafeKeyHash), Vault backups (Backup.key), .pass files, Server.pvk. Safe
keys come from vault_safes via --ibd (InnoDB scan) or --sql dump.

For authorized security testing / research only.
"""

import argparse
import glob
import re
from binascii import a2b_hex, b2a_hex
from hashlib import sha1
from os import path, walk
from struct import unpack

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from impacket.structure import Structure


# ---------------------------------------------------------------------------
# Key file loaders
# ---------------------------------------------------------------------------

class RecoveryKey:
    """Loads the RSA-2048 recovery private key from recprv.key."""

    def __init__(self, der_data=None, filename=None):
        if filename:
            self.key = self._load_file(filename)
        elif der_data:
            self.key = self._load_der(der_data)

    @classmethod
    def _load_file(cls, filename):
        keydata = open(filename, 'rb').read()[4:]
        return cls._load_der(keydata[8:])

    @classmethod
    def _load_der(cls, data):
        return serialization.load_der_private_key(data, password=None)


# ---------------------------------------------------------------------------
# On-disk structures
# ---------------------------------------------------------------------------

class VaultKeyBlock:
    """
    Common wrapped-key format used for every persisted symmetric key.

    Layout (100 bytes on disk before PKCS7 padding):
        version  [4]   big-endian 0x00000002 = AES-256
        key      [32]  raw AES-256 key material
        zeros    [44]  padding
        sha1     [20]  SHA1(version || key || zeros)

    After AES-CBC decryption the result may be 48 bytes (no zeros/hash)
    or 80/100 bytes depending on context.  _decode() handles all variants.
    """

    @staticmethod
    def decode(data):
        """Return the 32-byte key from a decrypted VaultKeyBlock blob."""
        assert len(data) in (40, 48, 80, 100), f"Unexpected VKB length {len(data)}"
        assert int.from_bytes(data[:4], 'big') == 2, "VKB version != 2"
        if len(data) >= 100:
            assert sha1(data[:80]).digest() == data[80:100], "VKB SHA-1 integrity check failed"
        return data[4:36]

    @staticmethod
    def check_integrity(data):
        """Return True if SHA1(data[:80]) == data[80:100]."""
        return len(data) >= 100 and sha1(data[:80]).digest() == data[80:100]


class SafeItem(Structure):
    # Offsets assume RecoveryKeySize = 256 (RSA-2048).
    structure = (
        ("Magic",                   "4s=0"),
        ("RecoveryKeySize",         ">2H=0"),
        ("PayloadSize",             "<2L"),
        ("_ItemMeta",               "<2L"),
        ("EncryptedItemKey",        '64s=b""'),
        ("_Reserved",               "<4L"),
        ("_EncryptedRecoveryKey",   "_-EncryptedRecoveryKey", 'self["RecoveryKeySize"]'),
        ("EncryptedRecoveryKey",    ":"),
        ("_Padding1",               '214s=b""'),
        ("SafeKeyHash",             '20s=b""'),
        ("_Padding2",               '214s=b""'),
        ("UnknownSectionTag",       '>2H'),
        ("_UnknownSection",         '128s=b""'),
        ("_SectionTag2",            '>2s=b""'),
        ("_CipherPreamble",         '1090s=b""'),
        ("_ciphers",                ":"),
    )

    def __init__(self, data):
        Structure.__init__(self, data)
        if data is not None:
            self.parse_blocks()
            del self['_ciphers']

    def parse_blocks(self):
        cipher_data = self['_ciphers']
        block_size = 508
        index = 0
        for i in range(0, len(cipher_data), block_size):
            chunk = cipher_data[i:i + block_size]
            if len(chunk) < block_size:
                break
            index = i // block_size
            self[f'Cipher{index}'] = chunk[:496]
        self['_count_Cipher'] = index


class BackupItem(Structure):
    structure = (
        ("MagicBackup",           "4s=0"),
        ("WrappedSessionKey",     "80s=0"),
        ("EncryptedRecoveryKey",  "256s=0"),
        ("PlaintextSample",       "214s=0"),
        ("AlgorithmID",           "<1L"),
        ("RecoveryKeyType",       "<1L"),
        ("_Reserved1",            "<1L"),
        ("Magic",                 "4s=0"),
        ("DataSize",              "<L=0"),
        ("_Padding1",             '4s=b""'),
        ("SessionIntegrityBlock", "144s=b"""),
        ("BackupKeyHash",         "20s=b"""),
        ("_Padding2",             '44s=b""'),
        ("SessionKeyHash",        '20s=b""'),
        ("_Padding3",             '44s=b""'),
        ("Version",               '6s=b""'),
        ("_HeaderPadding",        '160s=b""'),
        ("_ciphers",              ":"),
    )

    def __init__(self, data):
        Structure.__init__(self, data)
        if self["Magic"] != b"\x03\x00\x60\xc0" and self['MagicBackup'] != b'ft\x00\x00':
            raise ValueError("Magic bytes are wrong")
        if data is not None:
            self.parse_blocks()
            del self['_ciphers']

    def parse_blocks(self):
        cipher_data = self['_ciphers']
        block_size = 508
        index = 0
        for i in range(0, len(cipher_data), block_size):
            chunk = cipher_data[i:i + block_size]
            if len(chunk) < block_size:
                break
            index = i // block_size
            self[f'Cipher{index}'] = chunk[:496]
        self['_count_Cipher'] = index


# ---------------------------------------------------------------------------
# Core crypto engine
# ---------------------------------------------------------------------------

class CACrypto:
    _oaep_sha1 = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA1()),
        algorithm=hashes.SHA1(),
        label=None,
    )
    _static_iv = b'NOHEADER' * 2   # hardcoded in dbmain.exe for .pass files

    def __init__(self, serverkey=None, recoverykey=None, sql_file=None, ibd_file=None):
        self._server_key = None
        self._recovery_key = recoverykey
        self._safe_keys = {}
        self._verbose = True

        if serverkey is not None:
            raw = serverkey if isinstance(serverkey, bytes) else open(serverkey, 'rb').read()
            self._server_key = self._decode_key(raw)
            self._log(f'[+] Server key : {b2a_hex(self._server_key).decode()}')

        if ibd_file is not None:
            self._safe_keys = self._load_safekeys_from_ibd(ibd_file, self._server_key)
            self._log(f'[+] Loaded {len(self._safe_keys)} safe keys from {ibd_file}')
        elif sql_file is not None:
            self._safe_keys = self.parse_sql(sql_file)
            self._log(f'[+] Loaded {len(self._safe_keys)} safe keys from {sql_file}')

        # Index SafeKeys by SafeKeyHash = SHA1(0x00000002 || SafeKey) (the
        # vault_safes.SafeKeyHash BLOB value) so items select by hash, not name.
        self._safe_keys_by_hash = {}
        if self._server_key and self._safe_keys:
            for enc_hex in self._safe_keys.values():
                try:
                    enc = a2b_hex(enc_hex)
                    vkb = AES.new(self._server_key, AES.MODE_CBC, enc[:16]).decrypt(enc[16:64])
                    self._safe_keys_by_hash[sha1(vkb[:36]).digest()] = enc_hex
                except Exception:
                    continue
            self._log(f'[+] Indexed {len(self._safe_keys_by_hash)} safe keys by SafeKeyHash')

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------

    def _log(self, msg):
        if self._verbose:
            print(msg)

    # ------------------------------------------------------------------
    # Primitive helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _decode_key(raw):
        """Strip VaultKeyBlock header and return the 32-byte (or 16-byte) key."""
        assert len(raw) in (40, 48, 80, 100), f"Unexpected key blob length {len(raw)}"
        version = int.from_bytes(raw[:4], 'big')
        return raw[4:36] if version == 2 else raw[4:20]

    @staticmethod
    def _aes_cbc_dec(key, iv, data):
        ct = AES.new(key, AES.MODE_CBC, iv).decrypt(data)
        try:
            return unpad(ct, AES.block_size)
        except ValueError:
            return ct

    # ------------------------------------------------------------------
    # Safe key loading
    # ------------------------------------------------------------------

    @staticmethod
    def _load_safekeys_from_ibd(ibd_path, server_key):
        """
        Heuristic SafeKey extraction from vault_safes.ibd.

        Scans InnoDB leaf pages for (SafeName, SafeKey) pairs.
        Validates each 64-byte candidate blob by decrypting with server_key
        and checking that the resulting VaultKeyBlock starts with version 0x02.
        Duplicate blobs (same key, different name due to adjacent varchar columns)
        are deduplicated; the first matching name is kept.

        Note: InnoDB compact format stores adjacent varchar columns without
        separators, so names like "SystemSystem Database" may appear - these
        are artifacts of SafeName + SafeDesc being adjacent.  The valid safe
        name is the shorter initial segment.
        """
        data = open(ibd_path, 'rb').read()
        PAGE_SIZE = 16384
        results = {}
        seen_keys = set()

        for page_i in range(len(data) // PAGE_SIZE):
            page = data[page_i * PAGE_SIZE:(page_i + 1) * PAGE_SIZE]
            if b'infimum' not in page:
                continue
            for m in re.finditer(rb'[A-Z][A-Za-z0-9 _\-]{2,28}(?=[^\x20-\x7e]|\Z)', page):
                name = m.group().decode('ascii')
                pos = m.end()
                window = page[pos:pos + 512]
                for i in range(len(window) - 63):
                    blob = window[i:i + 64]
                    if len(set(blob)) < 25:
                        continue
                    try:
                        pt = AES.new(server_key, AES.MODE_CBC, blob[:16]).decrypt(blob[16:64])
                        if pt[:4] == b'\x00\x00\x00\x02':
                            k = blob.hex()
                            if k not in seen_keys:
                                seen_keys.add(k)
                                results[name] = k
                            break
                    except Exception:
                        continue
        return results

    @staticmethod
    def _unescape_mysql_binary(s):
        """Decode a MySQL _binary'...' escaped string literal to bytes."""
        result = bytearray()
        i = 0
        while i < len(s):
            if s[i] == '\\' and i + 1 < len(s):
                c = s[i + 1]
                escapes = {'0': 0, 'n': 10, 'r': 13, 't': 9, '\\': 92, "'": 39, 'Z': 26}
                result.append(escapes.get(c, ord(c)))
                i += 2
            else:
                result.append(ord(s[i]) if isinstance(s[i], str) else s[i])
                i += 1
        return bytes(result)

    @staticmethod
    def parse_sql(sql_file):
        """
        Extract SafeName → encrypted_SafeKey mapping from a vault_safes SQL file.

        Handles two formats:
          - ibd2sql output:  SafeKey stored as  0xAE9B...  hex string
          - mysqldump output: SafeKey stored as  _binary '\\xae\\x9b...'
        """
        SCHEMA = "ca_vault"
        TABLE  = "vault_safes"

        def quoted(name):
            return rf"(?:`?{re.escape(name)}`?)"

        full_table = rf"(?:{quoted(SCHEMA)}\.)?{quoted(TABLE)}"

        with open(sql_file, 'r', encoding='utf-8', errors='replace') as f:
            sql = f.read()

        # Parse CREATE TABLE for column names
        create_m = re.search(
            rf"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{full_table}\s*\((.*?)\)\s*;",
            sql, re.IGNORECASE | re.DOTALL,
        )
        if not create_m:
            raise ValueError("CREATE TABLE vault_safes not found")

        columns = []
        for line in create_m.group(1).split(','):
            tok = line.strip().split()
            if tok:
                columns.append(tok[0].strip('`'))

        # Parse INSERT VALUES
        def parse_values(values_str):
            vals, cur, in_str, esc = [], '', False, False
            for ch in values_str:
                if esc:
                    cur += ch; esc = False; continue
                if ch == '\\':
                    cur += ch; esc = True; continue
                if ch == "'":
                    in_str = not in_str; continue
                if ch == ',' and not in_str:
                    vals.append(cur.strip()); cur = ''
                else:
                    cur += ch
            vals.append(cur.strip())
            return [None if v.upper() == 'NULL' else v for v in vals]

        insert_pat = re.compile(
            rf"INSERT\s+INTO\s+{full_table}(?:\s*\([^)]+\)\s*)?\s+VALUES\s*\((.*?)\)\s*;",
            re.IGNORECASE | re.DOTALL,
        )

        mapping = {}
        for m in insert_pat.finditer(sql):
            row = dict(zip(columns, parse_values(m.group(1))))
            raw_name = row.get('SafeName', '') or ''
            raw_key  = row.get('SafeKey',  '') or ''

            # Decode SafeName
            if raw_name.startswith('_binary '):
                safe_name = CACrypto._unescape_mysql_binary(raw_name[8:]).rstrip(b'\x00').decode('utf-8', 'replace')
            else:
                safe_name = raw_name.strip()

            # Decode SafeKey
            if not raw_key:
                continue
            if raw_key.lower().startswith('0x'):
                safe_key_hex = raw_key[2:]
            elif raw_key.startswith('_binary '):
                safe_key_hex = CACrypto._unescape_mysql_binary(raw_key[8:]).rstrip(b'\x00').hex()
            else:
                continue

            if safe_name and safe_key_hex:
                mapping[safe_name] = safe_key_hex

        return mapping

    # ------------------------------------------------------------------
    # Safe item decryption
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_item_filename(fpath):
        pattern = r"^(?P<base>.*?)\.#(?P<version>\d+)#(?P<suffix>\.?.*)$"
        parts   = fpath.split('/')
        fname   = parts[-1]
        m = re.search(pattern, fname)
        if not m:
            return {"error": "Unexpected format", "filename": fname}
        base  = m.group('base')
        bparts = base.split('-')
        return {
            "vault":       parts[-3] if len(parts) >= 3 else None,
            "type":        bparts[0],
            "versionID":   int(m.group('version')),
            "accountName": f"{'-'.join(bparts[1:])}{m.group('suffix')}".strip('.'),
        }

    def _decrypt_safe_item_core(self, si, item_key):
        """Decrypt all cipher blocks and return trimmed plaintext."""
        chunks = []
        for i in range(si['_count_Cipher'] + 1):
            blk = si[f'Cipher{i}']
            chunks.append(self._aes_cbc_dec(item_key, blk[:16], blk[16:]))
        secret = b''.join(chunks)
        return secret[:si['PayloadSize']]

    def decrypt_safe_item_with_recovery_key(self, data):
        si = SafeItem(data)
        self._log(f'[+] SafeItem: recovery key size = {si["RecoveryKeySize"]}')

        safe_key_vkb = self._recovery_key.decrypt(si['EncryptedRecoveryKey'], self._oaep_sha1)
        safe_key     = self._decode_key(safe_key_vkb)
        self._log(f'[+] SafeKey (RSA)  : {b2a_hex(safe_key).decode()}')

        item_key_raw = self._aes_cbc_dec(safe_key, si['EncryptedItemKey'][:16], si['EncryptedItemKey'][16:])
        item_key     = self._decode_key(item_key_raw)
        self._log(f'[+] ItemKey        : {b2a_hex(item_key).decode()}')

        secret = self._decrypt_safe_item_core(si, item_key)
        return self._decode_secret(secret)

    def decrypt_safe_item_with_server_key(self, fpath):
        data           = open(fpath, 'rb').read()
        meta           = self._parse_item_filename(fpath)
        si             = SafeItem(data)

        # Select the SafeKey by the item's SafeKeyHash field, not by the safe
        # folder name.
        item_hash      = si['SafeKeyHash']
        enc_hex        = self._safe_keys_by_hash.get(item_hash)
        if enc_hex is None:
            raise KeyError(f"no vault_safes SafeKey matches item SafeKeyHash {item_hash.hex()}")
        enc_safe_key   = a2b_hex(enc_hex).rstrip(b'\x00')
        safe_key       = self._decode_key(self._aes_cbc_dec(self._server_key, enc_safe_key[:16], enc_safe_key[16:]))
        self._log(f'[+] SafeKey (DB, matched by SafeKeyHash {item_hash.hex()}) : {b2a_hex(safe_key).decode()}')

        item_key_raw   = self._aes_cbc_dec(safe_key, si['EncryptedItemKey'][:16], si['EncryptedItemKey'][16:])
        item_key       = self._decode_key(item_key_raw)
        self._log(f'[+] ItemKey        : {b2a_hex(item_key).decode()}')

        secret = self._decrypt_safe_item_core(si, item_key)
        meta['secret'] = self._decode_secret(secret)
        return meta

    @staticmethod
    def _decode_secret(raw):
        try:
            return raw.decode('utf-8').rstrip('\x00')
        except UnicodeDecodeError:
            return raw

    # Safe items start with the vault data-block magic and a full fixed header
    # (SafeKeyHash at 0x23E); require that minimum size to reject non-item files.
    _SAFE_ITEM_MAGIC    = b'\x03\x00\x60\xc0'
    _SAFE_ITEM_MIN_SIZE = 594

    @classmethod
    def _is_safe_item(cls, fpath):
        """True if the file is a Safe item: magic bytes + minimum header size."""
        try:
            if path.getsize(fpath) < cls._SAFE_ITEM_MIN_SIZE:
                return False
            with open(fpath, 'rb') as fh:
                return fh.read(4) == cls._SAFE_ITEM_MAGIC
        except OSError:
            return False

    @classmethod
    def _find_safe_items(cls, folder):
        """Recursively find Safe-item files under folder (skips DB/metadata/junk)."""
        if path.isfile(folder):
            return [folder] if cls._is_safe_item(folder) else []
        found = []
        for root, _dirs, names in walk(folder):
            for n in names:
                fp = path.join(root, n)
                if cls._is_safe_item(fp):
                    found.append(fp)
        return sorted(found)

    def decrypt_safe_folder_with_recovery_key(self, folder):
        files = self._find_safe_items(folder)
        self._log(f'[+] Found {len(files)} safe item(s) under {folder}')
        quiet, self._verbose = self._verbose, False
        results = []
        for fpath in files:
            try:
                secret = self.decrypt_safe_item_with_recovery_key(open(fpath, 'rb').read())
                meta   = self._parse_item_filename(fpath)
                meta['secret'] = secret
                results.append(meta)
                print(meta)
            except Exception as e:
                print({'file': fpath, 'error': str(e)})
        self._verbose = quiet
        return results

    def decrypt_safe_folder_with_server_key(self, folder):
        files = self._find_safe_items(folder)
        self._log(f'[+] Found {len(files)} safe item(s) under {folder}')
        quiet, self._verbose = self._verbose, False
        results = []
        for fpath in files:
            try:
                results.append(self.decrypt_safe_item_with_server_key(fpath))
                print(results[-1])
            except Exception as e:
                print({'file': fpath, 'error': str(e)})
        self._verbose = quiet
        return results

    # ------------------------------------------------------------------
    # Backup decryption
    # ------------------------------------------------------------------

    def decrypt_backup(self, backup_data, backup_key_bytes):
        """
        Decrypt a CyberArk vault backup using Backup.key (BEK path).

        Chain:
          Backup.key  -[server_key AES-CBC]->  VaultKeyBlock  ->  BEK
          BEK  -[AES-CBC]->  WrappedSessionKey  ->  session_key
          session_key  -[AES-CBC per block]->  plaintext (gzip SQL dump)
        """
        si  = BackupItem(backup_data)

        # Step 1: recover BEK from Backup.key
        vkb = self._aes_cbc_dec(self._server_key, backup_key_bytes[:16], backup_key_bytes[16:])
        if len(vkb) >= 100:
            assert sha1(vkb[:80]).digest() == vkb[80:100], "Backup.key SHA-1 integrity check failed"
        bek = vkb[4:36]

        # Verify BEK matches this backup before doing any block decryption
        bek_hash = sha1(b'\x00\x00\x00\x02' + bek).digest()
        if bek_hash != si['BackupKeyHash']:
            raise ValueError(
                f"Wrong Backup.key - BEK hash {b2a_hex(bek_hash).decode()} "
                f"does not match header BackupKeyHash {b2a_hex(si['BackupKeyHash']).decode()}"
            )
        self._log(f'[+] BEK            : {b2a_hex(bek).decode()} (hash verified)')

        # Step 2: recover per-backup session key from WrappedSessionKey
        wsk            = si['WrappedSessionKey']
        session_key_vkb = self._aes_cbc_dec(bek, wsk[:16], wsk[16:64])
        session_key    = session_key_vkb[4:36]
        self._log(f'[+] Session key    : {b2a_hex(session_key).decode()}')

        # Step 3: decrypt cipher blocks
        n_blocks = si['_count_Cipher'] + 1
        chunks   = []
        for i in range(n_blocks):
            blk = si[f'Cipher{i}']
            chunks.append(AES.new(session_key, AES.MODE_CBC, blk[:16]).decrypt(blk[16:496]))
        try:
            chunks[-1] = unpad(chunks[-1], AES.block_size)
        except ValueError:
            pass

        plaintext = b''.join(chunks)
        self._log(f'[+] Decrypted {len(plaintext)} bytes across {n_blocks} blocks')
        return plaintext

    # ------------------------------------------------------------------
    # Miscellaneous vault files
    # ------------------------------------------------------------------

    def decrypt_pass_file(self, data):
        """Decrypt VaultUser.pass / ReplicationUser.pass (80 B) or VaultEmergency.pass (256 B)."""
        if len(data) == 256 and self._recovery_key is not None:
            # VaultEmergency.pass: RSA-OAEP-SHA1 with recprv.key
            from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
            from cryptography.hazmat.primitives import hashes as hazmat_hashes
            pt = self._recovery_key.decrypt(
                data,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hazmat_hashes.SHA1()),
                    algorithm=hazmat_hashes.SHA1(),
                    label=None,
                ),
            )
            password = pt.rstrip(b'\x00').decode()
            self._log(f'[+] VaultEmergency password : {password}')
            return password
        # VaultUser.pass / ReplicationUser.pass: AES-256-CBC with static IV
        pt = self._aes_cbc_dec(self._server_key, self._static_iv, data)
        try:
            password = pt[16:].split(b'\x00')[0].decode()
            self._log(f'[+] Password : {password}')
            return password
        except Exception:
            self._log(f'[!] Raw bytes : {b2a_hex(pt).decode()}')
            return pt

    def load_server_pvk(self, filename):
        """Load Server.pvk using server.key as the PEM passphrase."""
        pvk_data = open(filename, 'rb').read()
        key = serialization.load_pem_private_key(pvk_data, password=self._server_key)
        self._log(f'[+] Server.pvk loaded ({key.key_size}-bit RSA)')
        return key


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(
        description="arkdissector - CyberArk Vault offline decryption (tested on PAM v12.6)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Decrypt all NetworkOps items via recovery key
  %(prog)s -r recprv.key -id Safes/Data/NetworkOps/Root

  # Decrypt a single item via server key + ibd
  %(prog)s -s server.key --ibd vault_safes.ibd -i Safes/Data/NetworkOps/Root/<item>

  # Decrypt backup via Backup.key
  %(prog)s -s server.key -f dump.gz -bk Backup.key -o dump.decrypted.gz

  # Decrypt password file
  %(prog)s -s server.key -p VaultUser.pass
        """,
    )

    # Key material
    p.add_argument('-s',  '--serverkey',    help='server.key file')
    p.add_argument('-r',  '--recoverkey',   help='recprv.key file')

    # Safe key sources
    p.add_argument('--ibd', dest='ibd_file', help='vault_safes.ibd (direct InnoDB scan)')
    p.add_argument('-d',  '--sql',           help='vault_safes SQL dump (ibd2sql or mysqldump)')

    # Safe item targets
    p.add_argument('-i',  '--item',          help='single encrypted safe item file')
    p.add_argument('-id', '--item-folder',   help='folder of safe items (decrypts all recursively)')

    # Backup
    p.add_argument('-f',  '--backup-file',   help='encrypted backup file (.gz)')
    p.add_argument('-bk', '--backup-key',    help='Backup.key file (must match the backup; verified against the header hash)')
    p.add_argument('-o',  '--output',        help='output file for decrypted backup (default: <input>.decrypted.gz)')

    # Other vault files
    p.add_argument('-p',  '--passfile',      help='.pass file (VaultUser.pass / ReplicationUser.pass)')
    p.add_argument('-k',  '--pvk',           help='Server.pvk file')

    opts = p.parse_args()

    # ---- build CACrypto instance ----
    serverkey_bytes = open(opts.serverkey, 'rb').read() if opts.serverkey else None
    recprv          = RecoveryKey(filename=opts.recoverkey).key if opts.recoverkey else None
    ca = CACrypto(
        serverkey   = serverkey_bytes,
        recoverykey = recprv,
        ibd_file    = opts.ibd_file,
        sql_file    = opts.sql,
    )

    # ---- dispatch ----

    if opts.backup_file:
        if not opts.backup_key:
            p.error("--backup-key required for backup decryption")
        bk_bytes = open(opts.backup_key, 'rb').read()
        bf_bytes = open(opts.backup_file, 'rb').read()
        result   = ca.decrypt_backup(bf_bytes, bk_bytes)
        out_path = opts.output or (opts.backup_file + '.decrypted.gz')
        with open(out_path, 'wb') as fh:
            fh.write(result)
        print(f'[+] Written to {out_path}')

    elif opts.item:
        data = open(opts.item, 'rb').read()
        if recprv:
            secret = ca.decrypt_safe_item_with_recovery_key(data)
            print(f'[+] Secret:\n{secret}')
        elif serverkey_bytes:
            meta = ca.decrypt_safe_item_with_server_key(opts.item)
            print(f'[+] {meta}')
        else:
            p.error("provide -s server.key or -r recprv.key")

    elif opts.item_folder:
        if recprv:
            ca.decrypt_safe_folder_with_recovery_key(opts.item_folder)
        elif serverkey_bytes:
            ca.decrypt_safe_folder_with_server_key(opts.item_folder)
        else:
            p.error("provide -s server.key or -r recprv.key")

    elif opts.passfile:
        if not serverkey_bytes:
            p.error("-s server.key required")
        ca.decrypt_pass_file(open(opts.passfile, 'rb').read())

    elif opts.pvk:
        if not serverkey_bytes:
            p.error("-s server.key required")
        ca.load_server_pvk(opts.pvk)

    else:
        p.print_help()


if __name__ == '__main__':
    main()
