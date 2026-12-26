# ChatBox · 文件传输助手

一个跑在 ARM 小板子（如 NanoPi R2S）上的自托管文件中转站。手机、电脑打开同一个网页就能互传文本、图片和文件，数据全部落在自己的磁盘上，不经过任何第三方服务器。

前端是原生 HTML + CSS + JavaScript，没有构建步骤；后端是 FastAPI + SQLite，单进程即可跑起来。

---

## 功能

### 传输

- 文本、图片、任意文件三类消息
- WebSocket 实时同步，任意一端发送，其它端立刻出现
- 图片点击看大图，文件点击直接下载
- 消息历史分页加载（「加载更多」）
- 全量搜索，按时间与内容过滤
- 文件落地在独立挂载点（如 U 盘），不占系统盘

### 账号

- 首个访问者自动成为管理员，之后注册必须填邀请码
- 邀请码只能由管理员登录后修改
- 密码 PBKDF2-SHA256 迭代 20 万次存储
- 签名 Cookie 会话（HMAC），默认 30 天，勾「记住我」才持久化
- **4 位配对码登录**：已登录的设备生成一个 4 位码，另一台设备输入即可登录，免输用户名密码；有效期 120 秒，连续错 5 次锁 60 秒
- 登录失败限流，同一 IP 5 次失败锁 60 秒，最长叠加到 15 分钟

### 分享

- 任意消息可生成**免登录**分享链接，接收方不用账号就能看
- 两种档位：24 小时内可多次打开 / 一次性（打开即失效）
- 链接本身带 HMAC 签名，服务端只存 nonce，猜不出来
- 文本消息也支持分享，走只读快照页面

### 可见性

- 每条消息有 `public` / `private` 两种可见性
- 私有消息只有作者本人和管理员可见，左侧有荧光色竖条标记
- 管理员可对**单条**一键切换，也可进入**批量模式**勾选多条后一次设置
- 私有消息仍然可以通过分享链接单独发给别人
- 文件直链 `/uploads/...` 也做鉴权，知道路径也下不到无权限的文件

### 运维

- 顶栏实时显示板子温度、磁盘占用、连接状态
- 「清空全部」只允许管理员，且要二次确认

---

## 快速开始

```bash
# 1. 依赖
python3 -m venv venv
./venv/bin/pip install -r requirements.txt

# 2. 启动
./venv/bin/uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

打开 `http://<板子IP>:8000`，第一个访问的人按提示创建管理员账号。

首次启动会在项目根目录自动生成：

- `chatbox.db` —— SQLite 数据库
- `secret.key` —— 32 字节随机密钥，用于 Cookie 与分享链接签名

**这两个文件都不要提交、不要外传。** 删掉 `secret.key` 会导致所有已登录会话和分享链接失效（数据本身不受影响）。

### systemd 部署

```ini
[Unit]
Description=ChatBox file transfer
After=network-online.target

[Service]
User=<user>
WorkingDirectory=/opt/chatbox
ExecStart=/opt/chatbox/venv/bin/uvicorn backend.main:app --host 0.0.0.0 --port 8000
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

如果 `uploads/` 指向外挂盘，再加两行，避免盘没挂上时把文件写到系统盘：

```ini
RequiresMountsFor=/mnt/usb
ConditionPathIsMountPoint=/mnt/usb
```

---

## 目录结构

```
chatbox/
├── backend/
│   ├── main.py        # 路由、WebSocket、静态页、鉴权中间件
│   ├── auth.py        # 账号、密码哈希、签名 Cookie、配对码、分享
│   ├── database.py    # SQLite 封装、可见性过滤
│   └── models.py      # Pydantic 模型
├── static/
│   ├── index.html     # 主界面（单文件，含全部样式与脚本）
│   ├── login.html
│   ├── register.html
│   ├── manifest.json  # 添加到主屏幕用
│   └── *.png          # 应用图标
├── uploads/           # 上传的文件（建议软链到大容量盘）
├── requirements.txt
└── README.md
```

---

## 关键接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 主界面（需登录） |
| GET | `/api/messages` | 消息列表，按可见性过滤 |
| GET | `/api/search` | 搜索，同样按可见性过滤 |
| GET | `/api/system` | 板子温度、磁盘占用 |
| POST | `/api/upload` | 上传文件 |
| GET | `/uploads/{path}` | 文件下载，按消息可见性鉴权 |
| DELETE | `/api/messages/{id}` | 删除单条，仅管理员 |
| POST | `/api/messages/visibility` | 批量设置可见性，仅管理员 |
| DELETE | `/api/clear` | 清空全部，仅管理员 |
| POST | `/api/share` | 生成分享链接 |
| GET | `/s/{token}` | 打开分享链接，免登录 |
| POST | `/api/auth/login` | 账号密码登录 |
| POST | `/api/auth/pair-login` | 配对码登录 |
| POST | `/api/auth/pair` | 生成配对码 |
| GET | `/api/auth/me` | 当前身份 |
| GET/POST | `/api/admin/invite` | 查看/修改邀请码，仅管理员 |
| WS | `/ws/chat` | 实时消息通道 |

鉴权靠中间件统一拦截，白名单只有登录页、注册页、`/static/`、`/s/` 和三个认证接口。WebSocket 走独立校验，因为 HTTP 中间件管不到握手。

---

## 安全设计说明

- **不存明文密码**：PBKDF2-SHA256，随机盐，20 万次迭代
- **Cookie 不存明文身份**：`v1.<uid>.<token_version>.<exp>.<HMAC>`，改密码会递增 `token_version`，旧会话立即失效
- **分享链接签名**：`v1.<exp>.<nonce>.<HMAC>`，服务端只存 nonce 和过期时间
- **路径穿越防护**：上传路径 resolve 后做前缀校验
- **直链鉴权**：`/uploads/` 不是静态目录挂载，而是先反查消息再判断可见性，无权限返回 404（不用 403，避免泄露文件是否存在）

已知取舍：

- 没有 CSRF token，靠 `SameSite=Lax` + 同源 JSON 请求
- 没有做多进程/多机部署，SQLite 单写入者
- 分享链接一旦发出，在过期前无法逐个吊销（一次性链接除外）

---

## 平台说明

在 NanoPi R2S（RK3328，1GB 内存，ARMbian）上实测可用：uvicorn 单进程启动约 4 秒，常驻内存不到 100MB。任何能跑 Python 3.10+ 的 Linux 机器都能部署，树莓派、老笔记本、NAS 同理。

---

## License

MIT
