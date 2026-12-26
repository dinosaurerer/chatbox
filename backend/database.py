import sqlite3
import os
from datetime import datetime
from typing import List, Optional
from .models import Message

# 消息可见性：
#   public  —— 所有登录用户可见（默认，保持原来的"大留言板"体验）
#   private —— 只有发送者本人和管理员可见


class Database:
    def __init__(self, db_path: str = "chatbox.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.init_db()

    def init_db(self):
        cursor = self.conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                content TEXT NOT NULL,
                message_type TEXT NOT NULL,
                file_path TEXT,
                file_name TEXT,
                file_size INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        # 迁移：归属与可见性。历史消息 user_id 为 NULL、visibility 默认 public，
        # 等价于"以前那种所有人都看得见"的旧语义，不需要额外回填。
        cols = {row[1] for row in cursor.execute("PRAGMA table_info(messages)")}
        if "user_id" not in cols:
            cursor.execute("ALTER TABLE messages ADD COLUMN user_id INTEGER")
        if "visibility" not in cols:
            cursor.execute(
                "ALTER TABLE messages ADD COLUMN visibility TEXT NOT NULL DEFAULT 'public'"
            )
        self.conn.commit()

    # ----- 内部工具 -----

    @staticmethod
    def _visible_where(viewer: Optional[dict]) -> tuple:
        """返回 (条件串, 参数列表)。viewer 为 None 表示匿名（只看公开）。"""
        if viewer and viewer.get("is_admin"):
            return "", []
        if viewer:
            return "(visibility = 'public' OR user_id = ?)", [viewer.get("id")]
        return "visibility = 'public'", []

    def _usernames(self, ids) -> dict:
        """批量取用户名；users 表尚未建立时静默降级为空映射。"""
        clean = [int(i) for i in {i for i in ids if i is not None}]
        if not clean:
            return {}
        marks = ",".join("?" * len(clean))
        try:
            rows = self.conn.execute(
                f"SELECT id, username FROM users WHERE id IN ({marks})", clean
            ).fetchall()
        except sqlite3.OperationalError:
            return {}
        return {row[0]: row[1] for row in rows}

    def _rows_to_messages(self, rows) -> List[Message]:
        names = self._usernames([r["user_id"] for r in rows])
        out = []
        for row in rows:
            d = dict(row)
            d["username"] = names.get(d.get("user_id"))
            out.append(Message(**d))
        return out

    # ----- 增 -----

    def add_message(self, content: str, message_type: str,
                    file_path: Optional[str] = None,
                    file_name: Optional[str] = None,
                    file_size: Optional[int] = None,
                    user_id: Optional[int] = None,
                    visibility: str = "public") -> int:
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO messages
                (content, message_type, file_path, file_name, file_size, user_id, visibility)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (content, message_type, file_path, file_name, file_size,
              user_id, "private" if visibility == "private" else "public"))
        message_id = cursor.lastrowid
        self.conn.commit()
        return message_id

    # ----- 查 -----

    _COLS = ("id, content, message_type, file_path, file_name, file_size, "
             "created_at, user_id, visibility")

    def get_messages(self, limit: int = 100, offset: int = 0,
                     viewer: Optional[dict] = None) -> List[Message]:
        self.conn.row_factory = sqlite3.Row
        where, args = self._visible_where(viewer)
        sql = f"SELECT {self._COLS} FROM messages"
        if where:
            sql += f" WHERE {where}"
        sql += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        rows = self.conn.execute(sql, [*args, limit, offset]).fetchall()
        return self._rows_to_messages(rows)

    def get_message(self, message_id: int) -> Optional[Message]:
        self.conn.row_factory = sqlite3.Row
        row = self.conn.execute(
            f"SELECT {self._COLS} FROM messages WHERE id = ?", (message_id,)
        ).fetchone()
        if not row:
            return None
        return self._rows_to_messages([row])[0]

    def can_view(self, msg: Message, viewer: Optional[dict]) -> bool:
        if viewer and viewer.get("is_admin"):
            return True
        if msg.visibility != "private":
            return True
        return bool(viewer) and msg.user_id == viewer.get("id")

    def get_message_by_file(self, file_path: str) -> Optional[Message]:
        """按 /uploads 下的相对路径找对应消息，用于校验文件直链权限。"""
        if not file_path:
            return None
        self.conn.row_factory = sqlite3.Row
        row = self.conn.execute(
            f"SELECT {self._COLS} FROM messages WHERE file_path = ? "
            "ORDER BY id DESC LIMIT 1",
            (file_path,),
        ).fetchone()
        return self._rows_to_messages([row])[0] if row else None

    # ----- 删 -----

    def delete_message(self, message_id: int) -> bool:
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM messages WHERE id = ?", (message_id,))
        deleted = cursor.rowcount > 0
        self.conn.commit()
        return deleted

    def set_visibility(self, ids, visibility: str) -> int:
        """批量改可见性，返回实际影响行数。单次最多 500 条，防止误点全表。"""
        clean = [int(i) for i in ids][:500]
        if not clean:
            return 0
        vis = "private" if visibility == "private" else "public"
        marks = ",".join("?" * len(clean))
        cursor = self.conn.execute(
            f"UPDATE messages SET visibility = ? WHERE id IN ({marks})",
            [vis, *clean],
        )
        self.conn.commit()
        return cursor.rowcount

    def clear_old_messages(self, days: int = 30) -> int:
        cursor = self.conn.cursor()
        cursor.execute("""
            DELETE FROM messages
            WHERE created_at < datetime('now', '-' || ? || ' days')
        """, (days,))
        deleted = cursor.rowcount
        self.conn.commit()
        return deleted

    def clear_all_messages(self) -> int:
        cursor = self.conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM messages")
        count = cursor.fetchone()[0]
        cursor.execute("DELETE FROM messages")
        self.conn.commit()
        return count

    def search_messages(self, keyword: str, limit: int = 50,
                        viewer: Optional[dict] = None) -> List[Message]:
        self.conn.row_factory = sqlite3.Row
        where, args = self._visible_where(viewer)
        cond = "(content LIKE ? OR COALESCE(file_name, '') LIKE ?)"
        if where:
            cond = f"{cond} AND {where}"
        sql = (f"SELECT {self._COLS} FROM messages WHERE {cond} "
               "ORDER BY created_at DESC, id DESC LIMIT ?")
        rows = self.conn.execute(sql, [f'%{keyword}%', f'%{keyword}%', *args, limit]).fetchall()
        return self._rows_to_messages(rows)


db = Database()
