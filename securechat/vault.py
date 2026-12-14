"""Versioned, password-encrypted SQLite history. SQLite sees ciphertext only.

Each record authenticates its index and previous ciphertext hash. An encrypted
state authenticates the count and final hash, including the empty-file case.
This detects record changes/deletions/reordering, not rollback of an entire DB.
"""

import fcntl
import hashlib
import json
import os
import sqlite3
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


class VaultError(Exception):
    pass


ZERO_HASH = b"\0" * 32
MAX_RECORD = 128 * 1024


class Vault:
    def __init__(self, path, password, *, create=False):
        self.path = Path(path).absolute()
        self._fd = None
        self._db = None
        self._aes = None
        try:
            self._open(password, create)
        except (InvalidTag, sqlite3.DatabaseError, ValueError, TypeError,
                KeyError, OverflowError, struct.error, UnicodeError) as exc:
            self.close()
            raise VaultError("口令错误，或记录文件已损坏/被篡改。") from exc
        except BaseException:
            self.close()
            raise

    def _open(self, password, create):
        if not isinstance(password, str) or not password:
            raise VaultError("口令不能为空。")
        if create and len(password) < 12:
            raise VaultError("新建记录的口令至少需要 12 个字符。")
        if create:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
        if create:
            flags |= os.O_CREAT | os.O_EXCL
        self._fd = os.open(self.path, flags, 0o600)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise VaultError("该记录正在被另一个进程使用；请先退出对应聊天或查看进程。") from exc
        os.fchmod(self._fd, 0o600)
        self._db = sqlite3.connect(str(self.path), timeout=5)
        self._db.execute("PRAGMA journal_mode=DELETE")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA trusted_schema=OFF")
        if create:
            self.salt, self.file_id = os.urandom(16), os.urandom(16)
        else:
            rows = self._db.execute(
                "SELECT version,salt,file_id,nonce,state FROM metadata WHERE id=1"
            ).fetchall()
            if len(rows) != 1:
                raise ValueError("missing metadata")
            version, self.salt, self.file_id, nonce, state = rows[0]
            if version != 1 or len(self.salt) != 16 or len(self.file_id) != 16:
                raise ValueError("unsupported metadata")
        key = Scrypt(salt=self.salt, length=32, n=2**15, r=8, p=1).derive(
            password.encode("utf-8")
        )
        self._aes = AESGCM(key)
        self._prefix = b"securechat/v1/" + self.salt + self.file_id
        if create:
            self.count, self.head = 0, ZERO_HASH
            nonce, state = self._encrypt_state(0, ZERO_HASH)
            with self._db:
                self._db.execute(
                    "CREATE TABLE metadata (id INTEGER PRIMARY KEY CHECK(id=1), "
                    "version INTEGER NOT NULL,salt BLOB NOT NULL,file_id BLOB NOT NULL,"
                    "nonce BLOB NOT NULL,state BLOB NOT NULL)"
                )
                self._db.execute(
                    "CREATE TABLE records (seq INTEGER PRIMARY KEY,"
                    "nonce BLOB NOT NULL,ciphertext BLOB NOT NULL)"
                )
                self._db.execute("INSERT INTO metadata VALUES (1,1,?,?,?,?)",
                                 (self.salt, self.file_id, nonce, state))
        else:
            plain = self._aes.decrypt(nonce, state, self._prefix + b"state")
            if len(plain) != 40:
                raise ValueError("invalid state")
            self.count = struct.unpack("!Q", plain[:8])[0]
            self.head = plain[8:]
            self.entries()  # Verify the complete chain before permitting writes.

    def _encrypt_state(self, count, head):
        nonce = os.urandom(12)
        state = self._aes.encrypt(nonce, struct.pack("!Q", count) + head,
                                  self._prefix + b"state")
        return nonce, state

    def _aad(self, seq, head):
        return self._prefix + b"record" + struct.pack("!Q", seq) + head

    def append(self, entry):
        plain = json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if not isinstance(entry, dict) or len(plain) > MAX_RECORD:
            raise VaultError("记录格式不正确，或单条记录过大。")
        seq, nonce = self.count + 1, os.urandom(12)
        ciphertext = self._aes.encrypt(nonce, plain, self._aad(seq, self.head))
        head = hashlib.sha256(nonce + ciphertext).digest()
        state_nonce, state = self._encrypt_state(seq, head)
        try:
            with self._db:
                self._db.execute("INSERT INTO records VALUES (?,?,?)", (seq, nonce, ciphertext))
                self._db.execute("UPDATE metadata SET nonce=?,state=? WHERE id=1",
                                 (state_nonce, state))
        except sqlite3.DatabaseError as exc:
            raise VaultError("加密历史写入失败，已停止聊天；请检查磁盘空间和文件权限。") from exc
        self.count, self.head = seq, head

    def entries(self):
        """Return verified entries, never a partially authenticated transcript."""
        result, head = [], ZERO_HASH
        try:
            for expected, row in enumerate(self._db.execute(
                    "SELECT seq,nonce,ciphertext FROM records ORDER BY seq"), 1):
                seq, nonce, ciphertext = row
                if (seq != expected or expected > self.count or len(nonce) != 12
                        or not 16 <= len(ciphertext) <= MAX_RECORD + 16):
                    raise ValueError("invalid record")
                plain = self._aes.decrypt(nonce, ciphertext, self._aad(seq, head))
                item = json.loads(plain)
                if not isinstance(item, dict):
                    raise ValueError("invalid entry")
                result.append(item)
                head = hashlib.sha256(nonce + ciphertext).digest()
            if len(result) != self.count or head != self.head:
                raise ValueError("record chain mismatch")
        except (InvalidTag, ValueError, TypeError, sqlite3.DatabaseError,
                UnicodeError, OverflowError, struct.error) as exc:
            raise VaultError("口令错误，或记录文件已损坏/被篡改。") from exc
        return result

    def close(self):
        if self._db is not None:
            self._db.close()
            self._db = None
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        self._aes = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
