# 台服支持说明（`autopcr/tw`）

台服适配全部收敛在独立的 `autopcr/tw/` 目录中，上游文件只保留极少量 `# [tw]` 接入点，便于直接同步上游更新。

## 两种账号填写方式

网页端平台选择 **台服**：

### 1. 凭据模式（推荐，已有会话凭据）

- **用户名**：`SHORT_UDID`（1–20 位数字）
- **密码**：`UDID:VIEWER_ID:TW_SERVER_ID`（例如 `00112233-4455-6677-8899-aabbccddeeff:1123456789:1`）
  - 也可以省略末尾区服写成 `UDID:VIEWER_ID`，会按 `VIEWER_ID` 首位（1–4）自动推断。
- 凭据格式错误时，网页保存会直接返回 400 和原因；已有坏凭据的账号仍可正常打开、修改和删除，只会在尝试登录时报错。

### 2. 引继码模式（换取并绑定新设备凭据）

- **用户名**：引继码（10 位数字）
- **密码**：引继密码（8–16 位，不含 `:`）
- 保存账号时，服务端会先生成一套新的 `(UDID, SHORT_UDID)`，调用 `tool/check_agreement → tool/signup → account/get_by_transition_code → account/chain_by_transition_code` 完成换绑。
- 成功后，账号文件会被改写为凭据模式（`SHORT_UDID` + `UDID:VIEWER_ID:SERVER_ID`），**不会保存原始引继密码**。

> **风险提醒**
>
> - 引继会真实改写账号的设备绑定：**原手机或模拟器上的登录状态会被顶掉**。
> - 引继密码在换绑后可能会失效，需要重新在游戏内设置。
> - `chain_by_transition_code` **绝不会自动重试**；若中途网络中断，请在 `cache/tw_transfer/` 中查看 pending 文件并使用 `--recover` 恢复。

## 命令行工具

### 引继码换取凭据

默认只预览目标账号（名字、等级），**不修改**任何绑定：

```bash
python -m autopcr.tw.transfer --code <引继码> --password <引继密码> [--server N]
```

确认无误后加 `--confirm` 才执行真实引继，并输出一行可直接导入的 TSV：

```bash
python -m autopcr.tw.transfer --code <引继码> --password <引继密码> --confirm [--alias 台服账号]
```

若 `chain` 中途发生网络异常，可从本地 pending 文件恢复：

```bash
python -m autopcr.tw.transfer --code <引继码> --recover [--alias 台服账号]
```

### 从 Android PlayerPrefs 提取凭据

```bash
python -m autopcr.tw.playerprefs "/path/to/playerprefs.xml" --alias "台服账号"
```

输出格式：`昵称<TAB>SHORT_UDID<TAB>UDID:VIEWER_ID:TW_SERVER_ID<TAB>台服`。请仅在可信设备上本地执行，导入后及时删除临时 TSV。

## 旧账号自动迁移

启动时会自动扫描 `cache/http_server/*/*.json` 中的台服账号：

- 若存在旧字段 `viewer_id`、`server_id` 或 `app_version`，会自动把 `viewer_id`/`server_id` 合并进 `password`（`UDID:VIEWER_ID[:SERVER_ID]`），并删除这三个字段。
- 原文件会备份为 `<文件名>.bak-tw`，然后原子替换。

## 环境变量

可在 `.env` 或 `docker-compose.override.yml` 中配置：

| 变量名 | 说明 | 默认值 |
| --- | --- | --- |
| `AUTOPCR_TW_APP_VERSION` | 台服客户端版本（全局） | `6.0.1` |
| `AUTOPCR_TW_RES_VERSION` | 兜底 HTTP `RES-VER`（响应后按服务端 `required_res_ver` 自动刷新） | `00620001` |
| `AUTOPCR_TW_UNITY_VERSION` | 台服 Unity 请求头版本 | `6000.0.58f2` |
| `AUTOPCR_TW_CURL_VERSION` | 台服 User-Agent 中的 libcurl 版本 | `8.10.1-DEV` |
| `AUTOPCR_TW_CARRIER` | `tool/signup` 使用的 carrier 字段 | 空字符串 |
| `AUTOPCR_TW_USE_SYSTEM_PROXY` | 是否走系统代理（默认直连） | `false` |
| `AUTOPCR_TW_DEVICE_ID` | 可选的稳定 `DEVICE-ID`（留空时按账号 UDID 派生） | 空 |
| `AUTOPCR_TW_API_ROOT` | 可选的台服 API 根地址覆盖 | 空 |
| `AUTOPCR_TW_API_CALL_INTERVAL` | 台服普通 API 最小调用间隔（秒）；兼容旧变量 `AUTOPCR_API_CALL_INTERVAL` | `0.5` |
| `AUTOPCR_TW_DAILY_API_CALL_INTERVAL` | 台服日常模块 API 最小调用间隔（秒，不低于普通间隔）；兼容旧变量 `AUTOPCR_DAILY_API_CALL_INTERVAL` | `1.0` |
| `AUTOPCR_TW_OFFICIAL_DB` | 是否优先从 So-net 官方资源清单解包数据库 | `true` |
| `AUTOPCR_TW_RESOURCE_BASE_URL` | 台服官方资源服务器根地址 | `https://img-pc.so-net.tw` |
| `AUTOPCR_TW_DB_CHECK_INTERVAL` | 台服数据库检查间隔（秒，最小 60） | `3600` |
| `AUTOPCR_TW_DB_VERSION_URL` | Expugn 镜像版本 JSON | Expugn raw URL |
| `AUTOPCR_TW_DB_URL` | Expugn 镜像 `master_tw.db` | Expugn raw URL |
| `AUTOPCR_TW_RAINBOW_PATH` | 自定义台服彩虹表路径 | `data/rainbow_tw.json` |
| `AUTOPCR_TW_ASSETBUNDLE_KEY` | 可选的 16 字节 AssetBundle 解密密钥（支持 `hex:...`） | 空 |

## 数据库与 UnityPy

- 本分支保持上游依赖约束（不修改 `pyproject.toml`、`requirements.txt`、`uv.lock`），默认锁定 `UnityPy>=1.10.18,<1.11`。
- 若当前环境安装了 `UnityPy < 1.25`，台服官方 Unity 6000 AssetBundle 解包失败时会**自动回退**到 Expugn 的已解码镜像（`master_tw.db`）。
- 如果希望直接使用 So-net 官方资源解包，可在运行环境中自行安装 `UnityPy >= 1.25.0,<2`。

## 每次拉取上游后的自检

```bash
git pull upstream main
python -m autopcr.tw.selfcheck
```

`selfcheck` 会检查所有被覆盖的模块方法、核心类、`BattlepassSeason`/`HomeIndexResponse` 字段，以及上游文件中的 `[tw]` 接入点是否完整。
