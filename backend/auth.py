"""ChatBox 认证：用户表、密码哈希、会话 Cookie、配对码、限流、邀请码。

零第三方依赖，只用标准库 + 现有 chatbox.db。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "chatbox.db"
SECRET_PATH = BASE_DIR / "secret.key"

COOKIE_NAME = "cb_session"
SESSION_DAYS = 30

# PBKDF2 迭代次数。RK3328 上单次约 0.2-0.4 s，登录时一次性开销可接受。
PBKDF2_ROUNDS = 200_000

PAIR_TTL = 120          # 配对码有效期（秒）
SHARE_TTL = 86400       # 分享链接默认有效期（秒）
PAIR_MAX_FAILS = 5      # 同 IP 连续失败次数上限
PAIR_LOCK = 60          # 首次锁定时长，之后翻倍
LOGIN_MAX_FAILS = 5
LOGIN_LOCK = 60
LOCK_CAP = 900          # 单 IP 锁定时长上限

USERNAME_RE = re.compile(r"^[A-Za-z0-9_\-\u4e00-\u9fa5]{2,20}$")
INVITE_RE = re.compile(r"^[A-Za-z0-9]{6,32}$")

MIN_PASSWORD = 8
MAX_PASSWORD = 128


# ---------- 编码与哈希 ----------

def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def hash_password(password: str, rounds: int = PBKDF2_ROUNDS) -> str:
    """返回 pbkdf2_sha256$迭代$盐$哈希，自带算法标识，方便以后升级参数。"""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return f"pbkdf2_sha256${rounds}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, rounds, salt_b64, hash_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        salt = _unb64(salt_b64)
        expected = _unb64(hash_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(rounds))
    except Exception:
        return False
    return hmac.compare_digest(dk, expected)


def password_problem(password: str) -> Optional[str]:
    """返回错误描述，None 表示合格。"""
    if len(password) < MIN_PASSWORD:
        return f"密码至少 {MIN_PASSWORD} 位"
    if len(password) > MAX_PASSWORD:
        return "密码太长了"
    if password.isdigit():
        return "密码不能全是数字"
    if len(set(password)) < 3:
        return "密码太简单了"
    return None


def username_problem(username: str) -> Optional[str]:
    if not USERNAME_RE.match(username or ""):
        return "用户名需 2-20 位，可用中英文、数字、下划线、横线"
    return None


# ---------- 存储 ----------

class AuthStore:
    def __init__(self, db_path: Path = DB_PATH):
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False, timeout=15)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self._init_schema()
        self.secret = self._load_secret()

        self._pairs: Dict[str, dict] = {}
        self._pair_fail: Dict[str, Tuple[int, float]] = {}
        self._login_fail: Dict[str, Tuple[int, float]] = {}
        self._pair_global_until = 0.0
        self._dummy_hash: Optional[str] = None

    # ----- 初始化 -----

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT COLLATE NOCASE NOT NULL UNIQUE,
                    pwd TEXT NOT NULL,
                    is_admin INTEGER NOT NULL DEFAULT 0,
                    token_version INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    last_login TEXT
                )
                """
            )
            # 分享链接：nonce 为一次性凭据，file_path 是 /uploads 下的相对路径
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS shares (
                    nonce TEXT PRIMARY KEY,
                    file_path TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used_at INTEGER,
                    once INTEGER NOT NULL DEFAULT 0,
                    created_by INTEGER
                )
                """
            )
            # 文本分享复用同一张表：kind='text' 时正文存 content，file_path 留空串
            cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(shares)")}
            if "kind" not in cols:
                self.conn.execute(
                    "ALTER TABLE shares ADD COLUMN kind TEXT NOT NULL DEFAULT 'file'"
                )
            if "content" not in cols:
                self.conn.execute("ALTER TABLE shares ADD COLUMN content TEXT")
            self.conn.commit()

    def _load_secret(self) -> bytes:
        try:
            if SECRET_PATH.exists():
                data = SECRET_PATH.read_bytes()
                if len(data) >= 32:
                    return data
        except OSError:
            pass
        key = secrets.token_bytes(32)
        fd = os.open(str(SECRET_PATH), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key)
        finally:
            os.close(fd)
        return key

    # ----- 用户 -----

    def count_users(self) -> int:
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()
        return int(row["n"]) if row else 0

    def get_user(self, uid: int) -> Optional[dict]:
        with self._lock:
            row = self.conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        return dict(row) if row else None

    def get_user_by_name(self, username: str) -> Optional[dict]:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
            ).fetchone()
        return dict(row) if row else None

    def list_users(self) -> list:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, username, is_admin, created_at, last_login FROM users ORDER BY id"
            ).fetchall()
        return [dict(r) for r in rows]

    def create_user(self, username: str, password: str, is_admin: bool = False) -> Optional[int]:
        pwd = hash_password(password)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            try:
                cur = self.conn.execute(
                    "INSERT INTO users (username, pwd, is_admin, created_at) VALUES (?, ?, ?, ?)",
                    (username, pwd, 1 if is_admin else 0, now),
                )
                self.conn.commit()
                return int(cur.lastrowid)
            except sqlite3.IntegrityError:
                return None

    def touch_login(self, uid: int) -> None:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            self.conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, uid))
            self.conn.commit()

    def set_password(self, uid: int, password: str) -> bool:
        """改密码同时把 token_version +1，让该账号所有旧 Cookie 立即失效。"""
        pwd = hash_password(password)
        with self._lock:
            cur = self.conn.execute(
                "UPDATE users SET pwd = ?, token_version = token_version + 1 WHERE id = ?",
                (pwd, uid),
            )
            self.conn.commit()
            return cur.rowcount > 0

    # ----- 邀请码（存在 config 表） -----

    def get_invite_code(self) -> str:
        with self._lock:
            row = self.conn.execute(
                "SELECT value FROM config WHERE key = 'invite_code'"
            ).fetchone()
        if row and row["value"]:
            return str(row["value"])
        return self.ensure_invite_code()

    def ensure_invite_code(self) -> str:
        code = secrets.token_hex(4).upper()  # 8 位，足够随机
        with self._lock:
            self.conn.execute(
                "INSERT INTO config (key, value) VALUES ('invite_code', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (code,),
            )
            self.conn.commit()
        return code

    def set_invite_code(self, code: str) -> bool:
        if not INVITE_RE.match(code or ""):
            return False
        with self._lock:
            self.conn.execute(
                "INSERT INTO config (key, value) VALUES ('invite_code', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (code,),
            )
            self.conn.commit()
        return True

    # ----- 会话令牌 -----

    def make_token(self, user: dict) -> str:
        exp = int(time.time()) + SESSION_DAYS * 86400
        payload = f"v1.{user['id']}.{int(user.get('token_version') or 0)}.{exp}"
        sig = hmac.new(self.secret, payload.encode("utf-8"), hashlib.sha256).digest()
        return f"{payload}.{_b64(sig)}"

    def _parse_token(self, token: str) -> Optional[Tuple[int, int]]:
        try:
            version, uid_s, tv_s, exp_s, sig_s = token.split(".")
        except ValueError:
            return None
        if version != "v1":
            return None
        payload = f"{version}.{uid_s}.{tv_s}.{exp_s}"
        expect = hmac.new(self.secret, payload.encode("utf-8"), hashlib.sha256).digest()
        try:
            if not hmac.compare_digest(expect, _unb64(sig_s)):
                return None
            if int(exp_s) < int(time.time()):
                return None
            return int(uid_s), int(tv_s)
        except Exception:
            return None

    def current_user(self, token: Optional[str]) -> Optional[dict]:
        if not token:
            return None
        parsed = self._parse_token(token)
        if not parsed:
            return None
        uid, tv = parsed
        user = self.get_user(uid)
        if not user or int(user.get("token_version") or 0) != tv:
            return None
        return user

    def authenticate(self, username: str, password: str) -> Optional[dict]:
        """校验账号密码。用户名不存在时也跑一次哈希，避免靠响应时间枚举用户。"""
        user = self.get_user_by_name(username)
        if user:
            if verify_password(password, user["pwd"]):
                return user
            return None
        # 假校验
        if self._dummy_hash is None:
            self._dummy_hash = hash_password(secrets.token_hex(8))
        verify_password(password, self._dummy_hash)
        return None

    # ----- 登录限流 -----

    def login_wait(self, ip: str) -> int:
        with self._lock:
            rec = self._login_fail.get(ip)
        if not rec:
            return 0
        _, until = rec
        remaining = until - time.time()
        return int(remaining) + 1 if remaining > 0 else 0

    def note_login_fail(self, ip: str) -> int:
        now = time.time()
        with self._lock:
            count, until = self._login_fail.get(ip, (0, 0.0))
            if until and until < now:
                count = 0
            count += 1
            lock = 0.0
            if count >= LOGIN_MAX_FAILS:
                lock = min(LOGIN_LOCK * (2 ** (count - LOGIN_MAX_FAILS)), LOCK_CAP)
            self._login_fail[ip] = (count, now + lock if lock else 0.0)
            return int(lock)

    def clear_login_fail(self, ip: str) -> None:
        with self._lock:
            self._login_fail.pop(ip, None)

    # ----- 配对码 -----

    def pair_wait(self, ip: str) -> int:
        now = time.time()
        with self._lock:
            if self._pair_global_until > now:
                return int(self._pair_global_until - now) + 1
            rec = self._pair_fail.get(ip)
        if not rec:
            return 0
        _, until = rec
        remaining = until - now
        return int(remaining) + 1 if remaining > 0 else 0

    def _note_pair_fail(self, ip: str) -> None:
        now = time.time()
        with self._lock:
            count, until = self._pair_fail.get(ip, (0, 0.0))
            if until and until < now:
                count = 0
            count += 1
            lock = 0.0
            if count >= PAIR_MAX_FAILS:
                lock = min(PAIR_LOCK * (2 ** (count - PAIR_MAX_FAILS)), LOCK_CAP)
            self._pair_fail[ip] = (count, now + lock if lock else 0.0)
            # 分布式兜底：全网 5 分钟内累计错 40 次，暂停配对入口 5 分钟
            total = sum(c for c, _ in self._pair_fail.values())
            if total >= 40:
                self._pair_global_until = now + 300

    def create_pair(self, uid: int) -> Tuple[str, int]:
        now = time.time()
        with self._lock:
            self._pairs = {c: v for c, v in self._pairs.items() if v["exp"] > now}
            for _ in range(64):
                code = f"{secrets.randbelow(10000):04d}"
                if code not in self._pairs:
                    self._pairs[code] = {"uid": uid, "exp": now + PAIR_TTL}
                    return code, PAIR_TTL
        raise RuntimeError("配对码生成失败，请重试")

    def consume_pair(self, code: str, ip: str) -> Optional[int]:
        now = time.time()
        with self._lock:
            rec = self._pairs.pop(code, None)
            if not rec:
                self._note_pair_fail(ip)
                return None
            if rec["exp"] < now:
                self._note_pair_fail(ip)
                return None
        self._pair_fail.pop(ip, None)
        return int(rec["uid"])

    # ----- 分享链接 -----

    def _share_sig(self, payload: str) -> str:
        digest = hmac.new(self.secret, payload.encode("utf-8"), hashlib.sha256).digest()
        return _b64(digest[:18])

    def create_share(self, uid: Optional[int], ttl: int = SHARE_TTL, once: bool = False,
                     file_path: str = "", text: Optional[str] = None) -> Tuple[str, int]:
        """生成签名链接。text 不为 None 时是文本分享，否则是文件分享。

        返回 (token, 到期时间戳)。
        """
        now = int(time.time())
        exp = now + max(60, int(ttl))
        nonce = secrets.token_urlsafe(9)
        payload = f"v1.{exp}.{nonce}"
        token = f"{payload}.{self._share_sig(payload)}"
        kind = "text" if text is not None else "file"
        with self._lock:
            self.conn.execute(
                "INSERT INTO shares (nonce, file_path, created_at, expires_at, once, created_by, kind, content) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (nonce, file_path or "", now, exp, 1 if once else 0, uid, kind, text),
            )
            self.conn.commit()
        return token, exp

    def resolve_share(self, token: str) -> Tuple[Optional[dict], str]:
        """校验链接。返回 (数据, 错误标记)；错误标记为空表示可用。

        数据形如 {"kind": "file"|"text", "file_path": str, "content": str|None,
                  "created_at": int}
        """
        try:
            version, exp_s, nonce, sig_s = (token or "").split(".")
            if version != "v1":
                return None, "invalid"
            payload = f"{version}.{exp_s}.{nonce}"
            if not hmac.compare_digest(self._share_sig(payload), sig_s):
                return None, "invalid"
            if int(exp_s) < int(time.time()):
                return None, "expired"
        except (ValueError, AttributeError):
            return None, "invalid"

        now = int(time.time())
        with self._lock:
            row = self.conn.execute(
                "SELECT file_path, content, kind, created_at, used_at, once "
                "FROM shares WHERE nonce = ?",
                (nonce,),
            ).fetchone()
            if not row:
                return None, "invalid"
            if row["used_at"]:
                return None, "used"
            if row["once"]:
                self.conn.execute(
                    "UPDATE shares SET used_at = ? WHERE nonce = ?", (now, nonce)
                )
                self.conn.commit()
        return {
            "kind": row["kind"] or "file",
            "file_path": str(row["file_path"] or ""),
            "content": row["content"],
            "created_at": int(row["created_at"] or now),
        }, ""

    def revoke_share(self, token: str) -> bool:
        """让一条链接立刻失效（不校验签名，只按 nonce 记废）。"""
        try:
            nonce = token.split(".")[2]
        except (IndexError, AttributeError):
            return False
        with self._lock:
            cur = self.conn.execute(
                "UPDATE shares SET used_at = ? WHERE nonce = ? AND used_at IS NULL",
                (int(time.time()), nonce),
            )
            self.conn.commit()
            return cur.rowcount > 0

    def purge_shares(self) -> int:
        """清掉过期超过 7 天的分享记录，避免表无限增长。"""
        cutoff = int(time.time()) - 7 * 86400
        with self._lock:
            cur = self.conn.execute("DELETE FROM shares WHERE expires_at < ?", (cutoff,))
            self.conn.commit()
            return cur.rowcount


auth = AuthStore()
try:
    auth.purge_shares()  # 启动时清一次过期超过 7 天的分享记录
except Exception:
    pass
