# ChatBox · 自托管文件中转站

一个跑在自己机器上的文件传输助手：手机和电脑打开同一个网页，就能互传文本、图片和文件。

文件全部落在自己的磁盘上，不经过微信、网盘，也不经过任何第三方服务器。

<p align="center">
  <img src="imgs/desktop-main.png" width="900" alt="桌面端主界面">
</p>

<p align="center"><sub>桌面端：消息列表 · 私有消息左侧荧光竖条 · 输入框上方的「公开 / 私有」开关 · 左下角拖拽上传区</sub></p>

后端 FastAPI + SQLite，前端是单文件原生 JS —— 没有构建步骤、没有 CDN、没有前端框架。在 1GB 内存的 ARM 板子上常驻不到 100MB。

---

## 功能

### 传输

- 文本、图片、任意文件三类消息，WebSocket 实时同步，一端发送其余端立刻出现
- 拖拽、点选、**剪贴板粘贴** 三种上传方式 —— 截完图按 Ctrl+V（手机上长按输入框），先弹确认框列出文件名与大小，点了「上传」才真正发出去
- **流式落盘**：按 1MB 分块写入，整个文件不进内存，所以 512MB 内存的板子也能收 100MB 的文件
- 单文件上限 100MB，扩展名白名单（图片 / 文档 / 压缩包 / 音视频共 14 种）
- 消息历史分页加载，全量搜索
- 超出大小上限时会删掉已写入的部分文件，不留半截文件

### 账号与权限分级

三种身份，权限边界写在服务端，不靠前端隐藏按钮：

| 能力 | 访客（未登录） | 普通成员 | 管理员 |
|---|:--:|:--:|:--:|
| 打开登录 / 注册页、`/static/` | ✅ | ✅ | ✅ |
| 打开分享链接（免登录） | ✅ | ✅ | ✅ |
| 收发文本、图片、文件 | — | ✅ | ✅ |
| 发送时自选 **公开 / 私有** | — | ✅ | ✅ |
| 查看公开消息 | — | ✅ | ✅ |
| 查看私有消息 | — | **仅自己发的** | 全部 |
| 生成 4 位配对码 | — | ✅ | ✅ |
| 切换**单条**消息可见性 | — | — | ✅ |
| **批量**设置可见性 | — | — | ✅ |
| 删除单条消息 | — | — | ✅ |
| 清空全部 | — | — | ✅ |
| 查看 / 修改邀请码 | — | — | ✅ |
| 查看板子温度与磁盘 | — | ✅ | ✅ |

几个容易被忽略的边界：

- **普通成员连自己发的消息也不能删**，删除动作完全收归管理员，避免手滑和越权
- 成员可以决定一条消息「发出时是公开还是私有」，但发出去之后不能自己再改（防止误操作把私密内容放出），改可见性是管理员的事
- 前端确实把「清空」「批量设置」「修改邀请码」对成员隐藏了，但更重要的是后端每个接口都重新判了一次 `is_admin`，绕过前端直接打接口也是 403

<p align="center">
  <img src="imgs/desktop-account-menu.png" width="760" alt="管理员账号菜单">
</p>

<p align="center"><sub>账号菜单随身份变化：管理员可见「修改邀请码」「批量设置可见性」，成员只有「生成配对码」和「退出登录」</sub></p>

#### 第一个管理员是怎么来的

空库第一次启动时，**第一个打开注册页的人**创建的就是管理员账号，没有预置账号、没有默认密码、没有初始口令。之后所有注册都必须填邀请码。

#### 邀请码（注册用）

- 首次启动自动生成一个 8 位十六进制随机码，存在 `config` 表
- 格式 6–32 位字母数字，比对时**不区分大小写**
- 只有管理员能在账号菜单里查看和修改，改完立即生效，已注册成员不受影响
- 没有邀请码就无法注册 —— 服务暴露在公网时，这一条就是唯一闸门

#### 配对码（登录用，不是注册）

邀请码和配对码经常被搞混，这里区分一下：

| | 邀请码 | 配对码 |
|---|---|---|
| 用途 | 注册**新账号** | 登录**已有账号** |
| 形态 | 6–32 位字母数字 | 4 位数字 |
| 有效期 | 长期，直到被管理员改掉 | 120 秒 |
| 谁能用 | 任何拿到码的人 | 只能给同一套部署的另一台设备 |
| 谁能生成 | 只有管理员 | 任何已登录用户 |

典型场景：电脑上已经登录了，手机懒得敲长密码 —— 电脑点「生成配对码」，屏幕弹出 4 位数字，手机登录页选「配对码」输入，就进去了。连续输错 5 次锁 60 秒。

#### 密码与登录

- 密码规则：8–128 位，不能全是数字，**去重后的字符种类 ≥ 3**（挡掉 `11111111`、`aaaaaaaa` 这类）
- 哈希用 PBKDF2-SHA256 + 每用户随机盐，迭代 20 万次
- 会话 Cookie 形如 `v1.<uid>.<token_version>.<exp>.<HMAC>`，默认 30 天，勾「记住我」才持久化
- **改密码会把 `token_version` 加一，该账号所有旧 Cookie 立即失效**，不用做会话表
- 登录失败限流：同 IP 连续 5 次失败锁 60 秒，持续堆积最长封 15 分钟
- 用户名不存在时也会空跑一次哈希，避免通过响应时间枚举账号

### 消息可见性

每条消息带 `visibility: public | private`。

- `public`：所有登录用户可见
- `private`：**只有作者本人和管理员**可见
- 视觉标记：左侧 3px 荧光黄绿竖条，时间行后跟一个「仅自己」
- 过滤是**全链路**的，不是只在前端藏起来：
  - 消息列表 `GET /api/messages`
  - 搜索 `GET /api/search`
  - 文件直链 `GET /uploads/...` —— 反查消息再判可见性，无权限返回 **404**（不用 403，避免泄露"这个文件存在")
  - WebSocket 推送 —— 私有消息只推给作者本人和管理员，其他人的浏览器根本收不到这条数据

管理员两种操作方式：

1. **单条**：消息右下角的 `⇄` 按钮，点一下在公开 / 私有之间切换，全端实时同步
2. **批量**：账号菜单 →「批量设置可见性」→ 底部弹出固定操作条 → 点消息即勾选（此时点图片不会放大、点文件不会下载）→ 选「设为公开」或「设为私有」

### 分享链接

任意一条消息都能生成**免登录**的分享链接，发给不用这个系统的人。

- 两种档位：**限时可多次**（1–720 小时，默认 24）/ **一次性**（打开即失效）
- 令牌形如 `v1.<过期时间>.<nonce>.<HMAC-SHA256>`，服务端只存 nonce、过期时间、是否用过、创建人，签名密钥是本地 `secret.key`，猜不出来也伪造不了
- 接收方不需要账号，页面只读
- 文本消息走**快照页**：内容在生成链接时存了一份，源消息删了链接照样能打开
- 文件消息复用同一套 `/uploads` 鉴权，只是把"登录身份"换成"分享令牌"
- 私有消息也能单独生成分享链接 —— 分享这个动作本身就是一次显式授权

### 界面

- 工业风排版：等宽字体、1px 硬边框、细网格背景、荧光黄绿点缀
- 顶栏实时显示板子温度（`TEMP`）、磁盘占用（`DISK`）、WebSocket 连接状态
- 图片点开看大图，文件点一下直接下载
- 手机上**操作按钮沉到时间行右侧**，不在消息右上角悬浮，短消息的气泡不会再被三个按钮压住
- PWA：`manifest.json` + `apple-touch-icon`，iPhone「添加到主屏幕」用的是自定义图标（黑底 + 荧光圆角框 + 向上箭头），不是网页截图

<p align="center">
  <img src="imgs/mobile-messages.png" width="270" alt="手机端消息列表">
  &nbsp;&nbsp;&nbsp;&nbsp;
  <img src="imgs/mobile-home-screen.png" width="270" alt="添加到主屏幕后的图标">
</p>

<p align="center"><sub>手机端：每条消息底部是「分享 / 切换可见性 / 删除」，私有消息左侧有荧光竖条；添加到主屏幕后是自定义图标</sub></p>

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

- `chatbox.db` —— SQLite 数据库（WAL 模式）
- `secret.key` —— 32 字节随机密钥，Cookie 和分享链接都用它签名

**这两个文件都不要提交、不要外传。** 删掉 `secret.key` 会让所有已登录会话和分享链接失效（数据本身不受影响）。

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

如果 `uploads/` 指向外挂盘，再加两行，避免盘没挂上时把文件写进系统盘：

```ini
RequiresMountsFor=/mnt/usb
ConditionPathIsMountPoint=/mnt/usb
```

### 挂到公网

最省事的是 Cloudflare Tunnel，不用开端口、不用公网 IP、自带 HTTPS：

```bash
cloudflared tunnel create chatbox
cloudflared tunnel route dns chatbox chat.example.com
cloudflared tunnel run --url http://127.0.0.1:8000 chatbox
```

Nginx 反代记得透传 WebSocket：

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    client_max_body_size 120m;
}
```

---

## 可调参数

常量集中在 `backend/auth.py` 和 `backend/main.py` 顶部，改完重启即可：

| 常量 | 默认值 | 作用 |
|---|---|---|
| `SESSION_DAYS` | 30 | Cookie 有效期（天） |
| `COOKIE_NAME` | `cb_session` | 会话 Cookie 名 |
| `PBKDF2_ROUNDS` | 200000 | 密码哈希迭代次数 |
| `MIN_PASSWORD` / `MAX_PASSWORD` | 8 / 128 | 密码长度范围 |
| `LOGIN_MAX_FAILS` / `LOGIN_LOCK` | 5 / 60 | 登录失败次数与锁定时长（秒） |
| `PAIR_TTL` | 120 | 配对码有效期（秒） |
| `PAIR_MAX_FAILS` / `PAIR_LOCK` | 5 / 60 | 配对码试错上限与锁定时长（秒） |
| `SHARE_TTL` | 86400 | 分享链接默认有效期（秒） |
| `MAX_SIZE` | 100MB | 单文件上限 |
| `CHUNK_SIZE` | 1MB | 上传落盘分块大小 |

分享链接的时长可以按次指定（`hours` 参数，1–720），不一定要改常量。

---

## 关键接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 主界面（需登录） |
| GET | `/api/messages` | 消息列表，按可见性过滤 |
| GET | `/api/search` | 搜索，同样按可见性过滤 |
| GET | `/api/system` | 板子温度、磁盘占用 |
| GET | `/uploads/{path}` | 文件下载，按消息可见性鉴权，无权限 404 |
| POST | `/api/upload` | 上传文件（`multipart`，可带 `visibility`） |
| DELETE | `/api/messages/{id}` | 删除单条，**仅管理员** |
| POST | `/api/messages/visibility` | 批量设置可见性，**仅管理员** |
| DELETE | `/api/clear` | 清空全部，**仅管理员**，前端有二次确认 |
| POST | `/api/share` | 生成分享链接（`hours`、`once`） |
| GET | `/s/{token}` | 打开分享链接，免登录 |
| POST | `/api/auth/login` | 账号密码登录 |
| POST | `/api/auth/register` | 注册（首个用户免邀请码） |
| GET | `/api/auth/register-info` | 注册页用：是否还需要邀请码 |
| POST | `/api/auth/pair` | 生成 4 位配对码 |
| POST | `/api/auth/pair-login` | 用配对码登录 |
| GET | `/api/auth/me` | 当前身份（含 `is_admin`） |
| POST | `/api/auth/logout` | 退出登录 |
| GET / POST | `/api/admin/invite` | 查看 / 修改邀请码，**仅管理员** |
| WS | `/ws/chat` | 实时消息通道 |

鉴权由中间件统一拦截，公开白名单只有登录页、注册页、`/static/`、`/s/` 和三个认证接口。WebSocket 单独校验，因为 HTTP 中间件管不到握手阶段。

---

## 安全设计

- **不存明文密码**：PBKDF2-SHA256，每用户随机盐，20 万次迭代
- **Cookie 不存明文身份**：`v1.<uid>.<token_version>.<exp>.<HMAC>`，改密码递增版本号即可作废全部旧会话
- **分享链接签名**：`v1.<exp>.<nonce>.<HMAC>`，服务端只存 nonce 和过期时间
- **路径穿越防护**：下载时把 `uploads/` 与目标路径都 `resolve()` 后做前缀校验，不能跳出上传目录
- **直链鉴权**：`/uploads/` 不是静态目录挂载，而是先反查消息再判可见性，无权限返回 404
- **权限判定在服务端**：按钮藏起来只是体验，接口层面每个敏感操作都重新校验 `is_admin`
- **无硬编码管理员密码**：清空之类的危险操作只认登录身份，代码里没有任何可用的默认口令

已知取舍：

- 没有 CSRF token，依赖 `SameSite=Lax` + 同源 JSON 请求
- 单进程单写入者，SQLite 不适合多机部署
- 分享链接发出后在过期前无法逐个吊销（一次性链接除外）
- 文本分享是快照，源消息删除后链接仍能打开

---

## 目录结构

```
chatbox/
├── backend/
│   ├── main.py        # 路由、WebSocket、静态页、鉴权中间件、分享页
│   ├── auth.py        # 账号、密码哈希、签名 Cookie、配对码、限流、邀请码
│   ├── database.py    # SQLite 封装、可见性过滤、批量更新
│   └── models.py      # Pydantic 模型
├── static/
│   ├── index.html     # 主界面（单文件，含全部样式与脚本）
│   ├── login.html
│   ├── register.html
│   ├── manifest.json  # 添加到主屏幕用
│   └── *.png          # 应用图标 / favicon
├── imgs/              # README 截图
├── uploads/           # 上传的文件（建议软链到大容量盘）
├── requirements.txt
└── README.md
```

数据表就三张：`messages`（消息 + 作者 + 可见性）、`users`（账号 + 是否管理员 + token 版本）、`shares`（分享令牌），外加一张 `config` 存邀请码。

---

## 平台说明

在 NanoPi R2S（RK3328 / 1GB 内存 / Armbian）上实测：uvicorn 单进程启动约 4 秒，常驻内存不到 100MB，数据库放 SD 卡、上传文件软链到 U 盘，减少写卡。

任何能跑 Python 3.10+ 的 Linux 机器都能用 —— 树莓派、老笔记本、NAS、群晖 Docker 同理。

---

## License

MIT
