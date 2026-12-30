# 捷途山海 T1 车控面板（jetour-t1-panel）

基于开源项目 [q10283245/chery-cloud-sdk](https://github.com/q10283245/chery-cloud-sdk) 扩展的**捷途山海 T1** 车控 Web 面板：
本机版跑在 `127.0.0.1`，公网版带完整登录鉴权（口令 + TOTP 动态码 + 会话 + CSRF + 防爆破），支持车况全量展示、定位、一键开关预设与操作回执翻页，并做了手机网页适配。

> ⚠️ 非官方项目，仅供自有车辆车主个人使用。远控涉及真实车辆，请自行评估风险；请遵守车辆厂商服务条款与当地法律法规。
> 本仓库已做脱敏：**不包含**任何账号、密码、车控 PIN、会话文件、加密口令、车辆 ID、服务器地址等真实凭据。

## 特性

- **顶部关键指标卡**：SOC、车门锁、操作回执摘要、车况上报时间，以及剩余油量（带油量条）、充电状态（充电中/完成绿色、故障红色）、平均油耗、平均电耗、总里程、车内外温度（车内/车外两行）；指标由后端 `stsp_metrics()` 统一格式化，云端 `-1` 无效占位按未知显示为 `—`（真实的 -0.5℃ 等负值正常显示）。
- **车况全量面板**：电量/续航/油量/四轮胎压/电瓶电压/车内外温度/电池健康与电池状态/门·窗·舱盖/锁止/灯光/空调等 5 组中文状态卡（动力电池与能耗、温度与空调、车门车窗与舱盖、锁止与行驶、灯光；不展示座舱与舒适分组），手机端自适应。
- **可执行动作白名单**：基于 `control_catalog()` + `stsp_feature_command()` 真实映射，从 53 项标准目录中筛出可执行动作；下拉按「开/关」预设（presets）分组，选中自动填参数，禁用项标注原因。
- **车控安全闸**：`/api/control` 强制 `confirm=true` 二次确认 + 白名单校验，拒绝未映射占位动作。
- **操作与回执**：顶部核心卡片区有「操作与回执」摘要卡（取代原发动机/空调卡）：状态色左边条 + 最新一条动作中文名 + 状态徽标 + 时间 + 结果消息，点击平滑滚动到完整回执区；完整回执区紧跟在常用车控下方，每 4 秒自动刷新（轻量接口 `/api/operations`，数据无变化不重绘，页面切到后台自动暂停），新操作高亮、执行中状态带呼吸提示；分页显示（默认每页 1 条只看最新一条，可调 1/5/10/20，带「最新 / 最早」快速跳转；翻看历史页时新操作到来不漂移），只读刷新挂起回执（绝不重发指令）。
- **解除阻塞**：某条指令停在未确认状态（`uncertain` 等）会占住该车的活动指令槽位，后续下发被拒；在操作记录中点「解除阻塞」并确认已核对车辆后，即按 SDK `mark-checked` 等价语义把该条标记为 `checked`、释放槽位（只改本地流水，不重发、不撤销原指令）。
- **定位**：需 `allow_location: true`；展示经纬度并支持跳转高德查看。
- **公网版鉴权**（`public_server.py`）：
  - 访问口令 scrypt 哈希存储（`auth.json`）
  - 可选 TOTP 动态验证码（纯 Python RFC 6238）
  - HttpOnly + SameSite=Strict 会话 Cookie；登录页可勾选「记住这台设备」：长期会话（滚动续期、换网络不踢、持久化到 `sessions.json` 服务重启不掉线，仅手动退出或 `revoke-sessions` 失效）；未勾选则仍为 30 分钟空闲 / 12 小时绝对过期且绑定来源 IP
  - 每会话 CSRF Token（`X-Bridge-Token`）
  - 按 IP 防爆破（5 次失败锁 15 分钟，递增封顶 2 小时）+ 限流
  - CSP 等安全响应头、审计日志 `audit.log`
  - 内建 HTTPS（自签证书）或反代模式（`JETOUR_TRUST_PROXY=1`）
- **令牌保活**：启动 5 分钟后首刷、之后每 6 小时用 PIN 刷新 `jtwToken`（`refresh_control_token.py`）。
- **手机当 App 用（PWA）**：内置 `local/manifest.webmanifest` 与 `local/icons/`（含 180×180 `apple-touch-icon`），页面带 `apple-mobile-web-app-*` 元信息与安全区适配；iOS Safari「添加到主屏幕」即全屏运行。前提是 HTTPS 证书受系统信任（iOS 主屏幕独立窗口不弹证书警告，自签证书会白屏），做法见 `local/DEPLOY_PUBLIC.md` 第 8 节。图标可用 `python local/make_icons.py` 重新生成。

## 目录结构

```
jetour-t1-panel/
├── README.md
├── LICENSE                  MIT（衍生自 chery-cloud-sdk）
├── deploy/
│   └── jetour-panel.service systemd 单元示例（公网版）
└── local/                   覆盖到 chery-cloud-sdk/local/ 使用
    ├── web_server.py            本机版后端（同时被公网版复用：状态/预设/白名单）
    ├── public_server.py         公网版后端（登录鉴权 + TLS + 保活线程）
    ├── dashboard.html           面板前端（手机适配 + 分页 + 状态卡）
    ├── login.html               登录页
    ├── profiles.json            适配器配置（profile / allow_control / allow_location）
    ├── refresh_control_token.py 用 PIN 换取车控令牌（jtwToken）
    ├── keepalive_check.py       会话保活检测（只读探活 + 刷新车控令牌）
    ├── jetour_login.py          登录辅助
    ├── jetour_login_step.py     分步短信登录（口令走环境变量）
    ├── make_public_pack.py      打公网部署包（含凭据，注意保管）
    ├── requirements_public.txt  公网版依赖
    ├── start_web.cmd / start_public.cmd  Windows 启动脚本
    ├── DEPLOY_PUBLIC.md         公网部署说明（TLS / 反代 / 加固 / 运维）
    └── .env.example             环境变量示例
```

## 快速开始（本机版）

1. 取得 SDK 并放入本仓库的 `local/`：

```bash
git clone https://github.com/q10283245/chery-cloud-sdk.git
cd chery-cloud-sdk
# 用本仓库的 local/ 覆盖（或拷贝）进去
git clone https://github.com/<你的账号>/jetour-t1-panel.git /tmp/jetour-t1-panel
cp -r /tmp/jetour-t1-panel/local ./local
```

2. 安装依赖并登录（登录一次即可生成加密会话 `local/jetour.session.enc`）：

```bash
python -m venv .venv
.venv/Scripts/pip install -r local/requirements_public.txt   # Windows
# 或 .venv/bin/pip install -r local/requirements_public.txt  # Linux/macOS

# 登录链路见 local/jetour_login.py / jetour_login_step.py（手机号、短信码交互输入，不落明文）
```

3. 准备本地配置（**不要提交到 Git**）：

```bash
# local/.env.local
JETOUR_VEHICLE_ID=<你的 vehicle_id，可从 list_vehicles 查询>
JETOUR_PROFILE=jetour_t1
```

并把会话加密口令写入 `local/.mcp_passphrase`（自行生成的高熵随机串）、车控 PIN 写入环境变量 `JETOUR_CONTROL_PIN`（或 `local/control_pin.txt`）。

4. 启动：

```bash
python local/web_server.py --open      # http://127.0.0.1:8765
```

## 配置项

| 位置 | 变量 | 说明 |
| --- | --- | --- |
| `local/.env.local` 或环境变量 | `JETOUR_VEHICLE_ID` | 车辆 `vehicle_id`（`list_vehicles` 返回）。源码不硬编码 |
| 同上 | `JETOUR_PROFILE` | profile 名，默认 `jetour_t1` |
| 同上 | `CHERY_MCP_PASSPHRASE` | 会话加密口令（也可放 `local/.mcp_passphrase`） |
| 同上 | `JETOUR_CONTROL_PIN` | 6 位车控 PIN（也可放 `local/control_pin.txt`） |
| 环境变量 | `JETOUR_WEB_PORT` | 本机版端口，默认 `8765` |
| 环境变量 | `JETOUR_BIND` / `JETOUR_PUBLIC_PORT` | 公网版监听地址/端口，默认 `127.0.0.1` / `8790` |
| 环境变量 | `JETOUR_TLS_CERT` / `JETOUR_TLS_KEY` | 公网版内建 HTTPS 证书路径 |
| 环境变量 | `JETOUR_TRUST_PROXY` / `JETOUR_ALLOW_IPS` | 反代信任 / 来源 IP 白名单 |

## 公网部署

见 [`local/DEPLOY_PUBLIC.md`](local/DEPLOY_PUBLIC.md)：口令初始化 `python local/public_server.py set-password`、启用 TOTP `enable-totp`、TLS/反代、防火墙加固、审计与轮换。`deploy/jetour-panel.service` 给出了 systemd 加固示例（`ProtectSystem=strict`、`ProtectHome=true` 等，注意 `ReadWritePaths` 需指向 `local/`）。

## 脱敏说明（本仓库不含以下内容）

- 车辆账号/手机号、App 登录密码、短信验证码、车控 PIN
- 会话文件 `jetour.session.enc`、加密口令 `.mcp_passphrase`、`device_id.txt`
- `operations.sqlite3`（历史操作回执）、`keepalive.log`、`audit.log`、`auth.json`（口令哈希 / TOTP 密钥）
- 真实 `vehicle_id`、VIN、服务器 IP/账号、部署包 zip

上述文件均已加入 `.gitignore`。车辆 ID 通过 `JETOUR_VEHICLE_ID` 注入；其余凭据全部在运行时由部署者自行生成/配置。

## License

MIT。衍生自 [q10283245/chery-cloud-sdk](https://github.com/q10283245/chery-cloud-sdk)（MIT, Copyright (c) 2026 q10283245 and contributors）。
