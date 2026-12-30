# 捷途山海 T1 车控面板 · 公网部署说明

本包是「公网部署版」：`local/public_server.py` 带登录鉴权，提供与本地版相同的车况 / 定位 / 开·关预设 / 白名单 / 二次确认能力。

## 1. 服务器前置要求

- Windows Server 2012 R2 及以上（Linux 同样适用） / Python **3.9–3.12**（2012 R2 最高装 3.12；安装时勾选 Add to PATH）
- 安装依赖（在解压后的根目录执行）：
  ```
  pip install -r local\requirements.txt
  ```
- 出网 HTTPS 443 可访问原厂接口（车况/车控要连奇瑞云端）

## 2. 包内容（解压后目录）

```
jetour-public/
  python/src/chery_vehicle_sdk/      SDK
  mcp/src/chery_vehicle_mcp/         AgentAdapter 适配层
  local/public_server.py             公网版服务（登录鉴权）
  local/web_server.py                共用车况/预设/白名单逻辑
  local/dashboard.html               面板前端
  local/login.html                   登录页
  local/profiles.json                配置（allow_control / allow_location 已开）
  local/jetour.session.enc           加密会话（含 jtwToken）
  local/.mcp_passphrase              会话加密口令
  local/control_pin.txt              6 位车控 PIN
  local/operations.sqlite3           历史回执库
  local/refresh_control_token.py     车控令牌刷新
  local/requirements.txt             Python 依赖
  local/start_public.cmd             启动脚本
```

> 整个 `local/` 目录含敏感凭据：权限收紧为仅管理员可读，传完即删压缩包，勿放网盘/邮箱明文。

## 3. 首次配置（在服务器上执行）

```
cd jetour-public
python local\public_server.py set-password     :: 设置访问口令（≥10 位，scrypt 哈希存储）
python local\public_server.py enable-totp      :: 可选：启用 TOTP 动态码，扫码/手输密钥进验证器
```

并新建 `local/.env.local` 写入本车 `vehicle_id`（源码不再硬编码，缺失会报 `vehicle_not_found`）：

```
JETOUR_VEHICLE_ID=v_xxxxxxxxxxxxxxxx
```
（`vehicle_id` 可通过 SDK `list_vehicles` 查询；也可用同名环境变量代替。）

## 4. 启动与 TLS

### 方式 A（推荐）：Caddy / Nginx 反代 + 正式证书
- 反代监听 443 转发到 `127.0.0.1:8790`
- 启动前设 `JETOUR_TRUST_PROXY=1`（信任 X-Forwarded-For / X-Forwarded-Proto，用于限流和 Secure Cookie）
- 示例（Caddy，有域名时自动申请 Let's Encrypt 证书）：
  ```
  car.example.com {
      reverse_proxy 127.0.0.1:8790
  }
  ```

### 方式 B：无域名，内建 HTTPS（自签证书）
```
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 825 -subj "/CN=jetour"
set JETOUR_BIND=0.0.0.0
set JETOUR_TLS_CERT=C:\jetour\cert.pem
set JETOUR_TLS_KEY=C:\jetour\key.pem
set JETOUR_PUBLIC_PORT=8790
python local\public_server.py
```
浏览器首次会提示证书不受信，确认继续即可；流量已加密。

> 切勿在公网直接跑明文 HTTP 暴露口令。

## 5. 防火墙与服务器加固（Windows Server 2012 R2）

- 防火墙仅放行面板端口（443 或 8790）与必要的运维端口
- **RDP 3389 不要对全网开放**：改端口 + 限制来源 IP，或只走 VPN/堡垒；服务器曾被境外 IP 爆破过
- 关闭 SMB(445)、WinRM(5985/5986)、不再用的端口
- 开启系统自动更新或至少安装最新补丁；2012 R2 已停止支持，建议尽快迁移到更新的系统
- 给面板设强口令 + 开 TOTP；可选 `JETOUR_ALLOW_IPS` 只放行自己的常用出口 IP
- `local/auth.json`、`control_pin.txt`、`.mcp_passphrase`、`jetour.session.enc` 仅管理员可读

## 6. 迁移后注意

- 本机原 `local/web_server.py`（8765）与 6 小时保活定时任务如继续运行，会与服务器各持一份会话并各自刷新 `jtwToken`，可能互相顶掉。**建议迁移后停用本机的网页服务和保活任务**，只保留服务器上的维护线程（启动 5 分钟后首刷，之后每 6 小时刷新车控令牌）。
- 会话若过期（原厂登录失效），需在能发短信的本机用 `local/jetour_login_step.py` 重新登录，再把新的 `local/jetour.session.enc` 上传覆盖服务器同名文件。

## 7. 日常运维

- 审计日志：`local/audit.log`（登录成败、车控下发、令牌刷新；不含口令/token）
- 会话策略：登录页勾选「记住这台设备」（默认勾选）→ 长期会话，重启服务/换 Wi-Fi 都不掉线，只在手动「退出登录」或执行 `revoke-sessions` 时失效；未勾选则 30 分钟空闲 / 12 小时绝对过期并绑定来源 IP。长期会话持久化在 `local/sessions.json`（0600，键为 cookie 值的 SHA-256，不存原始令牌；`public_server.py revoke-sessions` 可一键全端下线，运行中的服务需重启使内存会话同步失效）
- 备份：`local/` 目录整份加密备份（含会话与凭据）
- 轮换口令：`python local\public_server.py set-password`
- 退出登录：面板右上角「退出登录」，会话立即作废

## 8. 手机端当 App 用（PWA / iOS 主屏幕）

面板已内置 PWA 能力（`manifest.webmanifest` + `icons/` + iOS 元信息），无需打包 ipa：

1. **证书先受信任**。iOS 的「主屏幕 App」是独立 WebView 窗口，不弹证书警告页，自签证书会直接白屏。
   推荐两种做法之一：
   - 有域名：用 Caddy/Nginx + Let's Encrypt（见 4. 方式 A），全设备天然受信任；
   - 无域名：建私有根 CA 重签服务器证书（叶子证书需带 `subjectAltName=IP:服务器IP` 与 `extendedKeyUsage=serverAuth`），
     把根证书包成 `.mobileconfig` 描述文件发给手机安装，再到 设置 → 通用 → 关于本机 → 证书信任设置 打开完全信任。
     生成脚本见仓库外的 `tools/setup_ca_remote.sh` / `tools/build_ca_share.py`。
2. **Safari 打开 `https://服务器:端口/`**（应无任何证书警告）→ 分享 → 添加到主屏幕。
3. 桌面出现「T1 车控」图标，打开即全屏运行（`display: standalone`），状态栏颜色跟随 `theme-color`。
4. 注意：主屏幕 App 与 Safari 的 Cookie 不互通，首次打开需重新登录一次；会话 30 分钟空闲失效，面板会跳回登录页。
5. 图标可用 `python local/make_icons.py` 重新生成（依赖 Pillow，纯离线）。
