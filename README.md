# Octopus Assistant

Python 3.12 + FastAPI + PostgreSQL + Docker 的个人飞书只读工作台，并附带本机独立的运维监听与定时脚本（平台服务清单更新、每小时全服务安全扫描与 `pay-service` 支付回调专项巡检、`【PRO】SRE 告警` 常驻监听与自动根因分析）。

工作台仅提供个人会话与审批的只读同步和查阅，**不包含**即时状态卡片提醒、超时电话加急、DMS 卡片审查或后台自动审批功能，不会自动向本人或他人发消息、拨打电话或提交审批。

使用 **WebSocket 长连接接收事件 + OAuth 设备授权**，无需配置 HTTP 回调地址、公网域名、内网穿透或飞书授权重定向 URL。

## 启动

需要 Docker Engine / Docker Desktop、Docker Compose，以及用于生成配置的 Python 3。

```bash
python3 scripts/setup_env.py
uv sync --frozen
# Configure DATABASE_URL and MIGRATION_DATABASE_URL, then start local-infra first.
docker compose --profile maintenance run --rm --build migrate
docker compose up -d --build app worker
```

首次运行启动命令前，在 `.env` 填写 `FEISHU_APP_ID`、`FEISHU_APP_SECRET` 和共享数据库连接。配置脚本不会覆盖已有 `.env`；随机密钥仅写入文件，权限为 `0600`。

访问 `APP_BASE_URL`，默认 [http://localhost:8000](http://localhost:8000)，使用 `.env` 的 `APP_PASSWORD` 登录。点击“连接飞书”，再点击“打开飞书授权页面”，确认授权后回到工作台即可同步个人对话与审批。

本机端口被占用时，同时修改 `APP_PORT` 和 `APP_BASE_URL`，例如 `8180` 和 `http://localhost:8180`。**这个地址用于访问工作台，不需要填进飞书回调配置。**

本项目运行两个常驻容器，PostgreSQL 由独立的 `local-infra` Compose 管理：

| 服务 | 职责 |
| --- | --- |
| `app` | 个人飞书只读工作台、设备授权与读取接口；使用受限运行账号 |
| `worker` | 连接飞书 WSS、持久化事件收件箱并执行只读后台同步；使用同一运行账号 |
| `migrate` | maintenance profile 下的一次性 Alembic 迁移；仅使用本应用 owner 账号 |

共享 PostgreSQL 使用外部内部网络 `local-infra-assistant-db`，服务地址为 `shared-postgres:5432`。本应用独占数据库 `octopus_assistant`。

- `DATABASE_URL`：`octopus_assistant_runtime` 身份，仅有本应用所需读写权限。
- `MIGRATION_DATABASE_URL`：`octopus_assistant_owner` 身份，用于表结构迁移；该变量不会传入 `app` 或 `worker`。
- `DATABASE_WAIT_SECONDS`：启动时等待数据库与当前 Alembic 版本的期限，默认 60 秒；`/healthz` 同时检查连接和迁移版本。

```bash
docker compose ps
docker compose logs --tail 50 app worker
# 修改环境变量后让两个进程重新加载配置：
docker compose up -d --force-recreate app worker
# 保留数据卷，停止服务：
docker compose stop
```

## 飞书后台配置

在已有企业自建应用中：

1. 开通下面的只读用户身份权限，并将本人加入应用可用范围。
2. 在“事件与回调 → 事件配置”选择**使用长连接接收事件**。应用启动后可建立连接，无需填写请求地址。
3. 添加后台可选的所需事件并发布版本。
4. 回到工作台完成设备授权。

| 事件 | 用途 |
| --- | --- |
| `im.message.receive_v1` | 机器人可见消息的更新提示 |
| `approval.instance.status_changed_v4` | 可选增强：个人相关审批实例变化 |
| `approval.task.status_changed_v4` | 个人相关审批任务变化 |

| 用户身份权限 | 用途 |
| --- | --- |
| `offline_access` | 令牌自动刷新 |
| `contact:user.base:readonly` | 确认当前授权账号 |
| `im:chat:read` | 读取会话列表 |
| `im:message:readonly` | 读取消息内容 |
| `im:message.p2p_msg:get_as_user` | 个人单聊消息 |
| `im:message.group_msg:get_as_user` | 个人群聊消息 |
| `approval:task:read` | 待办、已办和知会列表；任务变化订阅 |
| `approval:instance:read` | 审批详情；实例变化订阅 |

工作台按 `.env` 的 `FEISHU_SCOPES` 请求授权。首次授权后会固定绑定账号和租户；可提前用 `FEISHU_ALLOWED_OPEN_ID` 限制账号。

## 同步、授权和数据保存

- 页面读取本地缓存，并每 10 秒刷新状态。个人业务数据使用 `user_access_token` 读取；应用令牌仅用于检查长连接在线数。
- `SYNC_PAGE_LIMIT` 默认 5，控制每批最大页数。数据和分页游标在一个事务提交；失败回滚当前批，已完成批次保留。
- 消息按 `message_id` 幂等更新；审批按 `(task_id, topic)` 保存分类。
- 同步任务持久化，可在进程重启后继续；临时错误退避重试。事件去重记录保留 7 天，仅记录事件 ID 和资源标识，不保存事件消息正文。
- 用户访问/刷新令牌使用 Fernet 加密，刷新用行锁串行化。请保留 `TOKEN_ENCRYPTION_KEY`。

## 平台研发服务清单

[平台研发团队服务清单](docs/platform-team-services.md) 从 Crane 完整分页读取应用和团队目录，按平台研发部（部门 ID `3`、标识 `platform`）的团队归属整理；包含所有登记类型，关联集群不代表当前正在运行。每次成功更新记录新增、移出和资料变更，查询失败或分页不完整时保留旧清单。

本机定时任务每天北京时间 **15:00** 更新项目内 Markdown，使用现有 `cockpit` 登录，不复制凭据，也不调用模型。该任务独立于 Docker 服务。

```bash
.venv/bin/python scripts/update_platform_services.py
.venv/bin/python scripts/platform_services_schedule.py install
.venv/bin/python scripts/platform_services_schedule.py status
# 停止定时更新：
.venv/bin/python scripts/platform_services_schedule.py stop
```

运行结果和日志保存在 `.data/platform-services/`，不会提交本地认证或运行快照。文档由脚本生成，团队归属应在 Crane 修改。

## 每小时安全扫描与 `pay-service` 支付回调专项巡检

本机独立 LaunchAgent `com.octopus.assistant.artex-monitor` 每小时整点（`:00`，Asia/Shanghai）自动扫描上一个完整小时（如 `15:00 ~ 16:00`）的生产日志，覆盖 **ARTEX 渗透、全服务扫描/漏洞探测/目录爆破以及 `pay-service` 支付回调专项统计**，并将结果通过已配置的 `lark-cli` 机器人身份私聊发送给本人：

- **覆盖数据源**：生产 TLS `access`（`ve volclog`，Topic `ba3aa770-1d4f-449c-85e2-b6524ee1fe2f`，自动使用 `--output-dir` 承接大结果）以及 Grafana 上的上海 / 北京 Istio 网关 TLS 数据源（`dfxosjify1og0e` / `afz77qtgxm48wb`，内网域名自动绕过本机代理）。
- **监控维度**：
  1. **ARTEX 专项渗透**：公网入口域名 → Istio 网关与路由 → 上游服务、WAF 经过/绕过状态、穿透波及内部下游服务及代表性证据。
  2. **全服务扫描与攻击统计（所有服务）**：识别常见扫描器与红队 UA（`gobuster`/`nmap`/`sqlmap`/`nikto`/`nuclei`/`zgrab`/`censys`/`paloaltonetworks` 等）、双/单编码路径穿越（`%252e`/`..%252f`/`%2e%2e`）、敏感端点/漏洞路径探测（`actuator/{env,heapdump,beans,mappings}`、`/stats/prometheus`、`/.env`、`/.git`、`wp-*`/`phpmyadmin`/`geoserver`/`nacos`/`druid`/`swagger`/`jndi:`/`etc/passwd`）及高频多路径 4xx 目录爆破；自动区分**外部攻击/扫描**与**内部安全测试**（如 `ahs-security-test-*`），按风险等级和是否出现 `HTTP 200` 穿透排序汇总所有受影响服务。
  3. **`pay-service` 支付回调安全与风险（单独列出）**：同时核验网关入口（`3rdgate.aihuishou.com` `third-gateway` 路由 `pay-service-1174` `/pay-service-notify/`）与 `pay-service` 应用日志（`/pay-service/notification/`），飞书推送仅聚焦安全与风险（路径穿越绕过、疑似伪造 POST、非 POST 枚举回调接口、已废弃/`TESTMCH` 探测、网关拦截的 `/pay-service/*` 探测及渠道业务报错），不展示正常成功回调流水（完整按渠道回调明细仅静默保留在本地归档）。
- **卡片呈现、自动细追研判与归档**：对每个外部受扫服务与 `pay-service` 回调异常组自动执行穿透与数据泄露研判（交叉核对 TLS 应用层实返码/业务码、网关路由与裸 IP 未路由 404、`js-service`/OSS 前端 SPA 响应字节与首页基线），逐项输出明确结论（`有穿透·查泄露` / `200·待确认` / `无穿透·SPA兜底` / `无穿透·应用拦截` / `无穿透·网关拦截`）并动态校准卡片告警等级与配色；通过飞书互动卡片 2.0（`--msg-type interactive`）发送结构化暗/浅色自适应报表（研判校准状态头部 + 4 列 KPI 指标卡 + 实险优先核查块 + 5 列全服务细追表格 + 可折叠逐项细追结论与证据/内部测试 + `pay-service` 支付回调安全风险区），仅在数据源异常时展示异常提示，不输出冗长数据源核验列表、正常支付回调表或本地路径；每小时完整明细静默归档在 `tmp/artex-monitor/artex-YYYY-MM-DD-HH.{md,json}`，调度日志与按小时幂等投递记录保存在 `.data/artex-monitor/`。

```bash
# 试跑上一个整点 1 小时扫描并预览飞书消息（不实际发消息）
.venv/bin/python scripts/artex_monitor.py --dry-run --print-message
# 手动正式执行（支持 --hours N 滚动窗口、--date YYYY-MM-DD 按日窗口或 --force-send）
.venv/bin/python scripts/artex_monitor.py
# 安装、查看状态或停用每小时整点定时任务
.venv/bin/python scripts/artex_monitor_schedule.py install
.venv/bin/python scripts/artex_monitor_schedule.py status
.venv/bin/python scripts/artex_monitor_schedule.py stop
```

## 【PRO】SRE 告警监听与自动根因分析

本机常驻 LaunchAgent `com.octopus.assistant.sre-alert-monitor` 持续监听飞书群 `【PRO】SRE 告警`（`oc_f1b0face2a3826cec0af304c95f9bd8b`），自动识别本人负责应用的真实告警卡片并执行只读根因与止血分析：

- **增量监听与过滤**：每 30 秒使用本机 `lark-cli` 的用户身份增量拉取新消息（无需将机器人拉入 SRE 群；首次启动以当前最新消息为水位线，不回溯历史告警）。自动忽略普通聊天消息、其他机器人回复及 `Fatal告警反馈提醒` 等非告警卡片，仅处理 `技术工程平台` 发出的真实告警卡片。
- **归属校验**：提取卡片中的 `相关应用`（为空时兜底 `服务` 字段），结合 `cockpit app list`（带本地缓存与定时刷新）判断是否命中本人作为 `Maintainers` 负责的应用；命中后不论等级、也不论是否已自动恢复，均按告警编号与消息 ID 去重后触发分析。
- **只读深度诊断与工具异常提醒**：触发分析前并发执行轻量只读探针（`cockpit`、`ve volclog`、Grafana、`agy`、`aliyun` DMS、`glab`、`~/Projects/rere`、飞书知识库）以及首屏核心证据预采（Cockpit `v1.2.2` 告警详情/应用元信息/多集群实例/发布/关联告警、按告警域自动路由的 Prometheus 多源指标趋势、TLS 日志聚合与错误样本、本地 git 变更），再拉起只读无头 `agy --print`（内置覆盖全告警域与多数据源 UID 的固定基础设施速查表）产出 **现象与影响评估、异常链路、根因分析、现阶段最快止血方案、关键核验证据**。守护进程自动为 `*.aihuishou.com` 内网接口绕过本机代理并区分内网离线与认证失效；若预检或诊断中途出现任何工具不可用、认证失效、权限不足或超时（含 `cockpit` 不可用导致归属校验受阻），均会在飞书私聊顶部高亮展示 `【工具不可用提醒】` 及修复建议，或发送独立的受阻提醒。
- **推送与双归档（飞书知识库 + 本地）**：分析完成后自动将完整报告（含现象、异常链路、根因、最快止血方案与关键证据）发布至固定飞书知识库路径（`https://atrenew.feishu.cn/wiki/FFOTwSKGOi1X6ckl4qmctojrnFe`）下对应年份子文档（如 `2026`，不存在则自动新建，已存在则直接复用），文档标题统一为 `{发生日期} {服务} {具体告警内容}`；同时通过 `OCTOPUS_ASSISTANT` 机器人私聊发送精简简报（仅保留精炼的现象、根因、工具异常提醒与可点击的飞书文档链接，不往 SRE 告警群回复），本地完整报告按日归档至 `tmp/sre-alerts/YYYY-MM-DD/*.{md,json}`，运行水位线、去重记录、应用缓存和守护日志保存在 `.data/sre-alert-monitor/`。

```bash
# 检查所有只读诊断工具当前是否可用（cockpit/TLS/Grafana/agy/aliyun/glab/本地源码）
.venv/bin/python scripts/sre_alert_monitor.py --check-tools
# 回放群内最新一条命中本人负责应用的告警做试跑预览（不发飞书、不改水位线）
.venv/bin/python scripts/sre_alert_monitor.py --replay-latest-owned --dry-run --print-message
# 回放指定 message_id 告警卡片
.venv/bin/python scripts/sre_alert_monitor.py --replay-message-id om_xxx --dry-run --print-message
# 安装、查看状态、重启或停用常驻监听 LaunchAgent
.venv/bin/python scripts/sre_alert_schedule.py install
.venv/bin/python scripts/sre_alert_schedule.py status
.venv/bin/python scripts/sre_alert_schedule.py restart
.venv/bin/python scripts/sre_alert_schedule.py stop
```

## 接口

除了首页、静态文件、登录和 `/healthz`，均需登录。登录后的所有 POST 请求需要 `X-CSRF-Token`，由 `/api/status` 返回。

| 方法与路径 | 功能 |
| --- | --- |
| `POST /auth/login` | 工作台登录，JSON `{"password":"..."}` |
| `POST /auth/feishu/start` | 创建设备授权，返回链接、用户确认码和有效期 |
| `POST /auth/feishu/poll` | 检查当前浏览器的授权状态 |
| `POST /auth/logout` | 退出工作台 |
| `GET /api/status` | 用户授权、长连接/同步进程状态、队列和分页进度 |
| `GET /api/chats` | 缓存会话，按 `last_activity_time` 倒序，支持 `q`、`offset`、`limit` |
| `GET /api/chats/{chat_id}/messages` | 缓存消息，支持 `thread_id`、`offset`、`limit` |
| `GET /api/approvals?topic=1` | 审批缓存；topic 为 `1/2/17/18` |
| `GET /api/approvals/{instance_code}` | 已保存的审批详情 |
| `GET /api/sync-runs` | 最近 30 次同步结果 |
| `POST /api/sync/chats` | 同步或继续会话列表 |
| `POST /api/sync/messages/{chat_id}` | 消息同步，JSON `{"days":7,"restart":false}` |
| `POST /api/sync/threads/{thread_id}` | 读取已知话题回复 |
| `POST /api/sync/approvals/{topic}` | 同步某一审批分类 |
| `POST /api/sync/instances/{instance_code}` | 读取已知审批详情 |
| `GET /api/openapi.json` | 登录后查看 OpenAPI 定义 |
| `GET /healthz` | 工作台数据库健康检查 |

## 开发与测试

```bash
uv sync --frozen
uv run ruff check .
node --check app/static/app.js
uv run pytest -q -m 'not integration'
```

使用真实的独立 PostgreSQL 运行集成测试，飞书 HTTP 服务及 WebSocket 帧均由测试模拟，不读取实际账号：

```bash
docker compose -f compose.test.yaml -p octopus-test up -d --wait
TEST_DATABASE_URL=postgresql+psycopg://octopus_test:test_only@localhost:55432/octopus_test uv run pytest -q
docker compose -f compose.test.yaml -p octopus-test down
```
