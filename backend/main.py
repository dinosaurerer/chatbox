import os
import uuid
import asyncio
import shutil
import html
import mimetypes
import aiofiles
from datetime import datetime
from pathlib import Path
from typing import List, Optional
from urllib.parse import quote

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, UploadFile, File, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .database import db
from .models import Message, WebSocketMessage
from .auth import (
    auth,
    COOKIE_NAME,
    SESSION_DAYS,
    password_problem,
    username_problem,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
UPLOAD_DIR = BASE_DIR / "uploads"

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)

app = FastAPI(title="ChatBox File Transfer Service")

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
# /uploads 不再用 StaticFiles 直挂：私有消息的文件必须按消息可见性校验，
# 否则登录用户只要拿到 UUID 路径就能绕过列表直接下载。

# CORS 已移除：前端与接口同源访问，无需跨域；带 Cookie 时通配来源本身也是非法组合。

active_connections: List[WebSocket] = []
_connections_lock = asyncio.Lock()
# WebSocket 对象 id -> 登录用户，广播时用来判断"私有消息该发给谁"
_conn_users: dict = {}


# ---------- 鉴权 ----------

PUBLIC_EXACT = {"/login", "/register", "/favicon.ico"}
PUBLIC_PREFIX = (
    "/static/",
    "/s/",
    "/api/auth/login",
    "/api/auth/register",
    "/api/auth/pair-login",
)


class LoginIn(BaseModel):
    username: str = Field(default="", max_length=64)
    password: str = Field(default="", max_length=200)
    remember: bool = True


class RegisterIn(BaseModel):
    username: str = Field(default="", max_length=64)
    password: str = Field(default="", max_length=200)
    invite: str = Field(default="", max_length=64)


class PairLoginIn(BaseModel):
    code: str = Field(default="", max_length=8)


class InviteIn(BaseModel):
    code: str = Field(default="", max_length=64)


class ShareIn(BaseModel):
    message_id: Optional[int] = None
    file_path: str = Field(default="", max_length=300)
    hours: int = Field(default=24, ge=1, le=720)
    once: bool = False


class VisibilityIn(BaseModel):
    ids: List[int] = Field(default_factory=list)
    visibility: str = Field(default="private", max_length=16)


def _client_ip(request: Request) -> str:
    # 只信 Cloudflare 的 CF-Connecting-IP，其余走直连地址
    cf = request.headers.get("cf-connecting-ip")
    if cf:
        return cf.strip()
    return request.client.host if request.client else "unknown"


def _set_session(resp, token: str, remember: bool = True) -> None:
    kwargs = dict(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        path="/",
    )
    if remember:
        kwargs["max_age"] = SESSION_DAYS * 86400
    resp.set_cookie(**kwargs)


@app.middleware("http")
async def auth_guard(request: Request, call_next):
    path = request.url.path
    if path in PUBLIC_EXACT or any(path.startswith(p) for p in PUBLIC_PREFIX):
        return await call_next(request)

    user = auth.current_user(request.cookies.get(COOKIE_NAME))
    if user is None:
        if path.startswith("/api/"):
            return JSONResponse({"detail": "未登录"}, status_code=401)
        target = path
        if request.url.query:
            target = f"{path}?{request.url.query}"
        return RedirectResponse(url=f"/login?next={quote(target, safe='')}", status_code=302)

    request.state.user = user
    return await call_next(request)


@app.get("/login")
async def login_page():
    return FileResponse(str(STATIC_DIR / "login.html"), media_type="text/html; charset=utf-8")


@app.get("/register")
async def register_page():
    return FileResponse(str(STATIC_DIR / "register.html"), media_type="text/html; charset=utf-8")


@app.get("/api/auth/register-info")
async def register_info():
    """注册页用来判断是不是第一个用户（第一个不需要邀请码）。"""
    return {"first": auth.count_users() == 0}


@app.post("/api/auth/login")
async def login(body: LoginIn, request: Request):
    ip = _client_ip(request)
    wait = auth.login_wait(ip)
    if wait > 0:
        return JSONResponse({"error": f"尝试次数过多，请 {wait} 秒后再试"}, status_code=429)

    username = body.username.strip()
    password = body.password
    if not username or not password:
        return JSONResponse({"error": "请填写账号和密码"}, status_code=400)

    user = auth.authenticate(username, password)
    if not user:
        lock = auth.note_login_fail(ip)
        msg = f"账号或密码不对，{lock} 秒后重试" if lock else "账号或密码不对"
        return JSONResponse({"error": msg}, status_code=401)

    auth.clear_login_fail(ip)
    auth.touch_login(user["id"])

    resp = JSONResponse(
        {"ok": True, "username": user["username"], "is_admin": bool(user["is_admin"])}
    )
    _set_session(resp, auth.make_token(user), remember=body.remember)
    return resp


@app.post("/api/auth/register")
async def register(body: RegisterIn):
    first = auth.count_users() == 0
    username = body.username.strip()
    password = body.password

    problem = username_problem(username) or password_problem(password)
    if problem:
        return JSONResponse({"error": problem}, status_code=400)

    if not first:
        expected = auth.get_invite_code()
        if not body.invite.strip() or body.invite.strip().upper() != expected.upper():
            return JSONResponse({"error": "邀请码不正确"}, status_code=400)

    uid = auth.create_user(username, password, is_admin=first)
    if uid is None:
        return JSONResponse({"error": "这个用户名已经被占用了"}, status_code=400)

    user = auth.get_user(uid)
    if first:
        auth.ensure_invite_code()

    resp = JSONResponse({"ok": True, "username": user["username"], "is_admin": first})
    _set_session(resp, auth.make_token(user), remember=True)
    return resp


@app.post("/api/auth/pair-login")
async def pair_login(body: PairLoginIn, request: Request):
    ip = _client_ip(request)
    wait = auth.pair_wait(ip)
    if wait > 0:
        return JSONResponse({"error": f"尝试次数过多，请 {wait} 秒后再试"}, status_code=429)

    code = body.code.strip()
    if len(code) != 4 or not code.isdigit():
        return JSONResponse({"error": "配对码是 4 位数字"}, status_code=400)

    uid = auth.consume_pair(code, ip)
    if uid is None:
        return JSONResponse({"error": "配对码无效或已过期"}, status_code=400)

    user = auth.get_user(uid)
    if not user:
        return JSONResponse({"error": "账号不存在"}, status_code=400)

    auth.touch_login(uid)
    resp = JSONResponse({"ok": True, "username": user["username"]})
    _set_session(resp, auth.make_token(user), remember=True)
    return resp


@app.post("/api/auth/pair")
async def create_pair(request: Request):
    user = request.state.user
    code, ttl = auth.create_pair(user["id"])
    return {"code": code, "expires_in": ttl}


@app.get("/api/auth/me")
async def me(request: Request):
    user = request.state.user
    return {
        "id": user["id"],
        "username": user["username"],
        "is_admin": bool(user["is_admin"]),
    }


@app.post("/api/auth/logout")
async def logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE_NAME, path="/")
    return resp


@app.get("/api/admin/invite")
async def get_invite(request: Request):
    user = request.state.user
    if not user["is_admin"]:
        return JSONResponse({"error": "只有管理员可以查看邀请码"}, status_code=403)
    return {"code": auth.get_invite_code()}


@app.post("/api/admin/invite")
async def set_invite(body: InviteIn, request: Request):
    user = request.state.user
    if not user["is_admin"]:
        return JSONResponse({"error": "只有管理员可以修改邀请码"}, status_code=403)
    code = body.code.strip().upper()
    if not auth.set_invite_code(code):
        return JSONResponse({"error": "邀请码需 6-32 位字母或数字"}, status_code=400)
    return {"ok": True, "code": code}


# ---------- 分享链接 ----------

_SHARE_CSS = """
html,body{margin:0;min-height:100%}
body{display:flex;justify-content:center;align-items:flex-start;background:#f4f3ef;color:#151515;
font-family:-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
background-image:linear-gradient(rgba(21,21,21,.055) 1px,transparent 1px),linear-gradient(90deg,rgba(21,21,21,.055) 1px,transparent 1px);
background-size:32px 32px;padding:32px 16px;box-sizing:border-box}
.box{width:min(100%,460px);background:#fff;border:1px solid #151515;box-shadow:8px 8px 0 rgba(21,21,21,.12)}
.hd{display:flex;justify-content:space-between;align-items:center;background:#151515;color:#fff;
padding:14px 18px;font-size:11px;letter-spacing:.16em;text-transform:uppercase}
.bd{padding:24px 22px}
h1{margin:0 0 8px;font-size:19px;letter-spacing:-.01em}
p{margin:0 0 18px;font-size:12px;line-height:1.7;color:#6b6b63;
font-family:ui-monospace,Menlo,Consolas,monospace}
.meta{margin-bottom:12px;font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:#8a877f;
font-family:ui-monospace,Menlo,Consolas,monospace}
pre.txt{margin:0 0 16px;padding:14px;border:1px solid #d8d5cc;background:#fbfbf8;
font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;line-height:1.85;
white-space:pre-wrap;word-break:break-word;max-height:62vh;overflow:auto}
.btn{display:block;width:100%;box-sizing:border-box;text-align:center;padding:12px;
border:1px solid #151515;background:#e8ff61;color:#151515;text-decoration:none;
font-family:inherit;font-size:12px;font-weight:700;letter-spacing:.06em;cursor:pointer}
.btn.ghost{background:#fff;margin-top:8px}
"""

_COPY_JS = """function copyShared(){
  var el=document.getElementById('txt'), btn=document.getElementById('cp');
  var t=el?el.innerText:'';
  function done(){ if(!btn)return; btn.textContent='已复制'; setTimeout(function(){btn.textContent='复制全文';},1500); }
  function fb(){
    var ta=document.createElement('textarea'); ta.value=t; ta.style.position='fixed'; ta.style.top='-1000px';
    document.body.appendChild(ta); ta.select();
    try{ if(document.execCommand('copy')) done(); }catch(e){}
    document.body.removeChild(ta);
  }
  if(navigator.clipboard&&window.isSecureContext){ navigator.clipboard.writeText(t).then(done).catch(fb); } else { fb(); }
}"""


def _share_page(title: str, badge: str, body: str) -> str:
    return (
        '<!DOCTYPE html>\n<html lang="zh-CN"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1.0">'
        '<meta name="theme-color" content="#151515">'
        '<link rel="apple-touch-icon" sizes="180x180" href="/static/apple-touch-icon.png">'
        f"<title>{title} · ChatBox</title><style>{_SHARE_CSS}</style></head><body>"
        f'<div class="box"><div class="hd"><span>ChatBox</span><span>{badge}</span></div>'
        f'<div class="bd">{body}</div></div></body></html>'
    )


def _share_gone_page(title: str, desc: str) -> str:
    body = f'<h1>{title}</h1><p>{desc}</p><a class="btn" href="/login">去登录</a>'
    return _share_page(title, "Share link", body)


def _share_text_page(text: str, created: int) -> str:
    try:
        stamp = datetime.fromtimestamp(created).strftime("%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError):
        stamp = ""
    body = (
        f'<div class="meta">分享于 {stamp} · {len(text)} 字</div>'
        f'<pre class="txt" id="txt">{html.escape(text)}</pre>'
        '<button class="btn" id="cp" type="button" onclick="copyShared()">复制全文</button>'
        '<a class="btn ghost" href="/login">去 ChatBox</a>'
        f"<script>{_COPY_JS}</script>"
    )
    return _share_page("分享的文字", "Shared text", body)


def _safe_upload_path(rel: str) -> Optional[Path]:
    """把 /uploads 下的相对路径解析成绝对路径；越界或文件不存在返回 None。"""
    if not rel:
        return None
    try:
        root = UPLOAD_DIR.resolve()
        target = (UPLOAD_DIR / rel).resolve()
    except (OSError, ValueError):
        return None
    if target != root and root not in target.parents:
        return None
    return target if target.is_file() else None


@app.get("/uploads/{file_path:path}")
async def serve_upload(file_path: str, request: Request):
    """文件直链同样受消息可见性约束：别人的私有文件一律当作不存在。"""
    target = _safe_upload_path(file_path)
    if target is None:
        raise HTTPException(status_code=404, detail="文件不存在")

    msg = db.get_message_by_file(file_path)
    if msg is None or not db.can_view(msg, request.state.user):
        raise HTTPException(status_code=404, detail="文件不存在")

    return FileResponse(str(target))


@app.post("/api/share")
async def make_share(body: ShareIn, request: Request):
    user = request.state.user
    file_path = ""
    text = None

    if body.message_id is not None:
        msg = db.get_message(body.message_id)
        if not msg:
            return JSONResponse({"error": "消息不存在"}, status_code=404)
        # 私有消息只有本人和管理员能生成分享链接
        if not db.can_view(msg, user):
            return JSONResponse({"error": "无权分享这条消息"}, status_code=403)
        if msg.file_path:
            file_path = msg.file_path
            if _safe_upload_path(file_path) is None:
                return JSONResponse({"error": "文件已经不在服务器上了"}, status_code=404)
        else:
            text = msg.content or ""
            if not text.strip():
                return JSONResponse({"error": "这条消息没有内容"}, status_code=400)
    else:
        file_path = body.file_path
        if _safe_upload_path(file_path) is None:
            return JSONResponse({"error": "文件不存在"}, status_code=404)

    token, exp = auth.create_share(
        user["id"], ttl=body.hours * 3600, once=body.once,
        file_path=file_path, text=text,
    )
    return {
        "url": f"/s/{token}",
        "expires_at": exp,
        "once": body.once,
        "kind": "text" if text is not None else "file",
    }


@app.get("/s/{token}")
async def open_share(token: str):
    data, err = auth.resolve_share(token)
    if err:
        title, desc = {
            "expired": ("链接已过期", "这条分享链接的有效期到了，请让分享的人重新生成。"),
            "used": ("链接已失效", "这是一次性链接，被打开过一次就作废了。"),
        }.get(err, ("链接无效", "地址不完整或被人改过，检查一下是不是复制漏了字符。"))
        return HTMLResponse(_share_gone_page(title, desc), status_code=410)

    if data["kind"] == "text":
        return HTMLResponse(
            _share_text_page(data["content"] or "", data["created_at"])
        )

    target = _safe_upload_path(data["file_path"])
    if target is None:
        return HTMLResponse(
            _share_gone_page("文件已删除", "分享的文件已经不在服务器上了。"), status_code=404
        )

    media, _ = mimetypes.guess_type(target.name)
    if media and media.startswith("image/"):
        # 图片直接内联预览，不弹下载框
        return FileResponse(str(target), media_type=media)
    return FileResponse(
        str(target), filename=target.name, media_type=media or "application/octet-stream"
    )


# ---------- 原有功能 ----------

@app.delete("/api/clear")
async def clear_history(request: Request):
    # 清库是破坏性操作，只认管理员身份，不再保留任何硬编码密码通道
    if not request.state.user["is_admin"]:
        raise HTTPException(status_code=403, detail="只有管理员可以清空历史记录")

    # 用 admin 视角取全量，确保私有消息关联的文件也一起删掉，不留孤儿文件
    messages = db.get_messages(limit=1000, viewer=request.state.user)
    for msg in messages:
        if msg.file_path:
            fp = UPLOAD_DIR / msg.file_path
            if fp.exists():
                fp.unlink()
    db.clear_all_messages()
    for conn in active_connections:
        try:
            await conn.send_json({"type": "cleared"})
        except:
            pass
    return {"status": "ok"}


@app.delete("/api/messages/{message_id}")
async def delete_message(message_id: int, request: Request):
    # 单条删除只允许管理员：普通成员连自己发的也不能删，避免误删和越权
    if not request.state.user["is_admin"]:
        raise HTTPException(status_code=403, detail="只有管理员可以删除消息")

    msg = db.get_message(message_id)
    if not msg:
        raise HTTPException(status_code=404, detail="消息不存在")

    # 有关联文件则一并删除物理文件
    if msg.file_path:
        fp = UPLOAD_DIR / msg.file_path
        if fp.exists():
            try:
                fp.unlink()
            except OSError:
                pass

    db.delete_message(message_id)

    # 广播给所有在线客户端，同步移除该消息
    await broadcast_message({"type": "deleted", "id": message_id})

    return {"status": "ok", "id": message_id}


@app.post("/api/messages/visibility")
async def set_messages_visibility(body: VisibilityIn, request: Request):
    # 批量改可见性只允许管理员
    if not request.state.user["is_admin"]:
        raise HTTPException(status_code=403, detail="只有管理员可以修改可见性")
    if body.visibility not in ("public", "private"):
        raise HTTPException(status_code=400, detail="visibility 只能是 public 或 private")
    if not body.ids:
        raise HTTPException(status_code=400, detail="没有选中任何消息")

    updated = db.set_visibility(body.ids, body.visibility)
    await broadcast_message({
        "type": "visibility",
        "ids": body.ids,
        "visibility": body.visibility,
    })
    return {"ok": True, "updated": updated}


@app.get("/", response_class=HTMLResponse)
async def read_root():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        async with aiofiles.open(index_file, mode="r", encoding="utf-8") as f:
            return await f.read()
    return HTMLResponse(content=f"<h1>ChatBox</h1><p>Frontend not found at {index_file}</p>")


@app.get("/api/messages")
async def get_messages(request: Request, limit: int = 100, offset: int = 0):
    messages = db.get_messages(limit=limit, offset=offset, viewer=request.state.user)
    return {"messages": [format_message(m) for m in messages[::-1]]}


@app.get("/api/search")
async def search_messages(request: Request, q: str = "", limit: int = 50):
    keyword = q.strip()
    if not keyword:
        return {"messages": [], "keyword": "", "total": 0}
    messages = db.search_messages(keyword, limit=limit, viewer=request.state.user)
    return {
        "messages": [format_message(m) for m in messages[::-1]],
        "keyword": keyword,
        "total": len(messages),
    }


def get_cpu_temp() -> Optional[float]:
    """读取 CPU 温度（摄氏度），失败返回 None。"""
    temp_paths = [
        "/sys/class/thermal/thermal_zone0/temp",
        "/sys/class/thermal/thermal_zone1/temp",
    ]
    for path in temp_paths:
        try:
            with open(path, "r") as f:
                raw = f.read().strip()
                if raw:
                    return int(raw) / 1000.0
        except (OSError, ValueError):
            continue
    return None


def get_disk_usage(path: str) -> Optional[dict]:
    """读取磁盘占用，失败返回 None。"""
    try:
        usage = shutil.disk_usage(path)
        percent = (usage.used / usage.total * 100) if usage.total > 0 else 0
        return {
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "percent": round(percent, 1),
        }
    except OSError:
        return None


@app.get("/api/system")
async def get_system_info():
    """返回系统状态：CPU 温度、根目录磁盘、上传目录磁盘。"""
    return {
        "cpu_temp": get_cpu_temp(),
        "disk_root": get_disk_usage("/"),
        "disk_uploads": get_disk_usage(str(UPLOAD_DIR)),
    }


@app.post("/api/upload")
async def upload_file(request: Request, file: UploadFile = File(...),
                      visibility: str = Form("public")):
    allowed_extensions = {".jpg", ".jpeg", ".png", ".gif", ".pdf", ".doc", ".docx", ".txt", ".zip", ".rar", ".mp4", ".mp3", ".xlsx", ".xls"}
    file_ext = Path(file.filename).suffix.lower()

    if file_ext not in allowed_extensions:
        raise HTTPException(status_code=400, detail="File type not allowed")

    today = datetime.now().strftime("%Y/%m/%d")
    date_dir = UPLOAD_DIR / today
    date_dir.mkdir(parents=True, exist_ok=True)

    unique_filename = f"{uuid.uuid4()}{file_ext}"
    file_path = date_dir / unique_filename

    # 流式分块写入，避免大文件一次性占满内存
    MAX_SIZE = 100 * 1024 * 1024  # 100MB
    CHUNK_SIZE = 1024 * 1024       # 1MB
    file_size = 0

    try:
        async with aiofiles.open(file_path, "wb") as f:
            while True:
                chunk = await file.read(CHUNK_SIZE)
                if not chunk:
                    break
                file_size += len(chunk)
                if file_size > MAX_SIZE:
                    raise HTTPException(status_code=400, detail="File too large (max 100MB)")
                await f.write(chunk)
    except HTTPException:
        # 超限则清理已写入的部分文件
        if file_path.exists():
            file_path.unlink()
        raise

    relative_path = f"{today}/{unique_filename}"

    is_image = file_ext in {".jpg", ".jpeg", ".png", ".gif"}

    message_id = db.add_message(
        content=file.filename,
        message_type="image" if is_image else "file",
        file_path=relative_path,
        file_name=file.filename,
        file_size=file_size,
        user_id=request.state.user["id"],
        visibility="private" if visibility == "private" else "public",
    )

    message = db.get_message(message_id)

    await broadcast_message(format_message(message))

    return {"id": message_id, "path": relative_path}


def format_message(msg: Message) -> dict:
    from datetime import timezone, timedelta
    try:
        dt = datetime.strptime(msg.created_at, "%Y-%m-%d %H:%M:%S")
        dt = dt.replace(tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=8)))
        display_time = dt.strftime("%H:%M")
    except Exception:
        display_time = msg.created_at
    return {
        "type": msg.message_type,
        "content": msg.content,
        "file_path": msg.file_path,
        "file_name": msg.file_name,
        "file_size": msg.file_size,
        "id": msg.id,
        "time": display_time,
        "user": msg.username or "",
        "user_id": msg.user_id,
        "visibility": msg.visibility or "public",
    }


@app.websocket("/ws/chat")
async def websocket_endpoint(websocket: WebSocket):
    # HTTP 中间件不覆盖 WebSocket，这里必须单独校验
    user = auth.current_user(websocket.cookies.get(COOKIE_NAME))
    if user is None:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    async with _connections_lock:
        active_connections.append(websocket)
        _conn_users[id(websocket)] = user

    try:
        recent_messages = db.get_messages(limit=50, viewer=user)
        await websocket.send_json({
            "type": "history",
            "messages": [format_message(m) for m in recent_messages[::-1]]
        })

        while True:
            data = await websocket.receive_json()
            msg_type = data.get("type", "text")
            content = data.get("content", "")

            if msg_type == "ping":
                # 心跳：前端用来判定连接是否半死
                await websocket.send_json({"type": "pong"})
                continue

            if msg_type == "text" and content:
                visibility = "private" if data.get("visibility") == "private" else "public"
                message_id = db.add_message(
                    content=content, message_type="text",
                    user_id=user["id"], visibility=visibility,
                )
                message = db.get_message(message_id)
                await broadcast_message(format_message(message))
    except WebSocketDisconnect:
        pass
    finally:
        async with _connections_lock:
            if websocket in active_connections:
                active_connections.remove(websocket)
            _conn_users.pop(id(websocket), None)


async def broadcast_message(message: dict):
    # 遍历快照，避免遍历时列表被修改
    # 只有"新消息"才按可见性挑人；deleted / cleared / visibility 这类控制事件全量下发
    is_new_message = message.get("type") in ("text", "image", "file")
    private = is_new_message and message.get("visibility") == "private"
    owner = message.get("user_id")

    async with _connections_lock:
        connections = list(active_connections)
        viewers = {id(c): (_conn_users.get(id(c)) or {}) for c in connections}

    dead_connections = []
    for connection in connections:
        if private:
            viewer = viewers.get(id(connection)) or {}
            # 私有消息只推给发送者本人和管理员，其他人连通知都收不到
            if not viewer.get("is_admin") and viewer.get("id") != owner:
                continue
        try:
            await connection.send_json(message)
        except Exception:
            dead_connections.append(connection)

    if dead_connections:
        async with _connections_lock:
            for conn in dead_connections:
                if conn in active_connections:
                    active_connections.remove(conn)
                _conn_users.pop(id(conn), None)
