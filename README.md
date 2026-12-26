# Clash-Config-Gen

[![Blog](https://img.shields.io/badge/Blog-910501.xyz-orange)](https://blog.910501.xyz/)
[![Bilibili](https://img.shields.io/badge/B%E7%AB%99-59438380-00a1d6?logo=bilibili)](https://space.bilibili.com/59438380)
[![YouTube](https://img.shields.io/badge/YouTube-10000%20AI%20Share-ff0000?logo=youtube&logoColor=white)](https://www.youtube.com/channel/UCqgvZnCN9-9pZcL4SWxmnDw)

`Clash-Config-Gen` 是一个面向 OpenClash / Clash Meta 的订阅配置生成器。它的核心目标很直接：把自建节点、`onekey.sh` 输出的 OpenClash YAML、手动补充节点和常用分流规则统一管理起来，最终生成一个可以被 OpenClash 真实拉取的订阅链接。

项目当前已经支持用户注册、登录、SQLite 持久化、管理员初始化、Docker 部署、GHCR 镜像发布和动态订阅接口。配置不再只存在浏览器会话里，容器重启后用户、节点、规则和订阅 Token 都会保留。

## 核心能力

| 能力 | 说明 |
| --- | --- |
| 真实订阅链接 | 每个用户拥有独立 Token，`/sub/{token}` 返回可被 OpenClash 拉取的 YAML |
| 持久化存储 | 使用 SQLite 保存用户、节点、规则、订阅 Token 和最终 YAML |
| 用户系统 | 支持普通用户注册登录，管理员账号由 Docker 环境变量初始化 |
| onekey 适配 | 支持导入 `onekey.sh` 打印的 OpenClash YAML 节点片段 |
| 手动节点 | 保留手动添加 SS、VLESS、VMess、TUIC、AnyTLS、Hysteria2、TrustTunnel 等节点 |
| 增强分流 | 默认使用 DustinWin `mihomo-ruleset`，补全 AI、流媒体、国内外域名与 IP 规则 |
| 规则自动更新 | 客户端按各规则集的 `interval` 更新。服务端默认缓存上游规则集，更新失败时保留旧文件并重试 |
| Docker 部署 | 使用 GHCR 镜像和 Docker Compose 运行，数据通过 volume 持久化 |
| 自动构建 | 推送到 `main` 后由 GitHub Actions 自动构建并发布镜像 |

## 兼容范围

- **协议**：可视化录入 Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Hysteria2、TUIC、TrustTunnel；YAML 导入支持 WireGuard。项目明确拒绝 `type: masque` 节点。
- **内核**：镜像使用 [Dockerfile](Dockerfile) 中 `ARG MIHOMO_VERSION` 指定的 Mihomo Meta 正式版，支持 AMD64 和 ARM64。默认在发布前执行 `mihomo -t`。
- **客户端**：OpenClash、Nikki、Clash Verge Rev、FlClash，以及其他支持对应 Mihomo 配置格式的客户端。

## 一键部署

在服务器中新建一个目录，例如 `clash-config-gen`，先生成仅保存在本机的 CSRF 密钥，再创建 `.env` 和 `docker-compose.yml`。密钥至少需要 32 个字符；下面的命令会生成 64 个十六进制字符：

```bash
mkdir -p clash-config-gen
cd clash-config-gen
umask 077
cat > .env <<ENVEOF
PUBLIC_BASE_URL=https://sub.example.com
CSRF_SECRET=$(openssl rand -hex 32)
# 可选：留空则不创建管理员
ADMIN_PASSWORD=
ENVEOF
chmod 600 .env
```

`.env` 只用于当前服务器，不要提交到 Git，也不要在多套部署之间复用。

必填变量：

- `PUBLIC_BASE_URL`：对外访问地址，订阅链接基于它生成；未设置时应用拒绝启动。
- `CSRF_SECRET`：至少 32 个随机字符；不能使用 `.env.example` 里的占位值，否则应用启动失败（进程直接退出）。

可选变量：`ADMIN_USERNAME` / `ADMIN_PASSWORD`（留空则不创建管理员，见下文）、`ALLOW_REGISTRATION`、`TRUSTED_PROXY_CIDRS`、`MIHOMO_HOME`、`MIHOMO_FIRST_RUN_TIMEOUT`、注册频率限制 `REGISTER_RATE_LIMIT_PER_WINDOW` / `REGISTER_RATE_LIMIT_WINDOW_SECONDS`、远程抓取总耗时上限 `EXTERNAL_FETCH_DEADLINE_SECONDS` 等，完整列表见 `.env.example`。

然后创建 `docker-compose.yml`：

```yaml
services:
  clash-gen:
    # 生产建议把 main 换成 sha-<提交短哈希>，避免浮动标签带来不可控升级
    image: ghcr.io/10000ge10000/clash-config-gen:main
    container_name: clash-gen
    restart: always
    stop_grace_period: 20s
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    ports:
      # 两个端口都只绑本机，公网入口统一由 Nginx/OpenResty 反代。
      # 8501 为 Streamlit 回滚入口，8000 为 FastAPI 主入口。
      - "127.0.0.1:8501:8501"
      - "127.0.0.1:8000:8000"
    environment:
      - PUBLIC_BASE_URL=${PUBLIC_BASE_URL:?请在 .env 中设置 PUBLIC_BASE_URL}
      - CSRF_SECRET=${CSRF_SECRET:?请在 .env 中设置 CSRF_SECRET}
      # 是否允许普通用户自行注册。公网部署建议保持 false。
      - ALLOW_REGISTRATION=false
      # HTTPS 部署保持 true；仅本地 HTTP 调试时临时设为 false。
      - AUTH_COOKIE_SECURE=true
      # 可信反代网段，详见下文“可信代理与客户端 IP”。
      - TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128,172.16.0.0/12
      # 初始化管理员账号；ADMIN_PASSWORD 留空则不创建。
      - ADMIN_USERNAME=${ADMIN_USERNAME:-admin}
      - ADMIN_PASSWORD=${ADMIN_PASSWORD:-}
      - APP_DB_PATH=/app/data/app.db
      - RULESET_CACHE_ENABLED=true
      - RULESET_UPDATE_INTERVAL=604800
      - RULESET_CACHE_DIR=/app/ruleset/dustinwin
    volumes:
      # 保存用户、节点、订阅 Token 和最终配置。不要删除这个目录。
      - ./data:/app/data
      # 保存自定义规则集文件。暂时不用也可以保留。
      - ./ruleset:/app/ruleset
```

启动：

```bash
docker compose up -d
```

更新：

```bash
docker compose pull
docker compose up -d
```

容器以非 root 用户（`app`，uid 10001）运行：入口脚本先以 root 修正 `/app/data`、`/app/ruleset` 的归属，再用 `setpriv` 降权，所以宿主机上属 root 的挂载目录无需手动改权限。

### 数据库备份与宿主机操作

SQLite 已启用 WAL 模式，容器内进程以 uid 10001 运行，`data/` 下除 `app.db` 外还会出现 `app.db-wal`、`app.db-shm`：

- 运行中备份请使用 `sqlite3 app.db ".backup '/path/backup.db'"` 或 Python 的 `sqlite3.Connection.backup()`。只复制主文件可能漏掉 WAL 中的事务。使用私有规则集时，也要备份 `ruleset/users/` 中的对应文件。
- 在宿主机上直接操作数据库，请用 `docker exec clash-gen ...` 或以 uid 10001 身份执行（如 `sudo -u '#10001' sqlite3 ...`），避免以 root 打开后生成属 root 的 `-wal` / `-shm` 文件，导致容器内进程之后只读失败。
- 入口脚本无法修正数据目录归属时会直接退出容器（而不是带着只读数据库继续运行），请按日志提示检查挂载目录权限。

### 可信代理与客户端 IP

应用只信任来自 `TRUSTED_PROXY_CIDRS` 内地址的 `X-Forwarded-For`，用于登录限流和日志。默认值只含本机回环地址。端口绑定到 `127.0.0.1` 后，经 Docker 端口映射进入容器的连接，对端地址是 docker bridge 网关（如 `172.24.0.1`），不在默认范围内，因此上面的示例追加了 `172.16.0.0/12`。该范围只在端口仅绑本机、反代与容器同机时可以放行；如果端口对外暴露，不要信任这个网段。

应用会从右往左跳过 `X-Forwarded-For` 中属于可信网段的地址，取第一个不可信地址作为客户端 IP，左侧可能被伪造的条目不予采用。站点套了 Cloudflare 而反代没有还原真实 IP 时，最右侧是 Cloudflare 边缘地址，需要把 [Cloudflare 官方网段](https://www.cloudflare.com/ips/) 也加进 `TRUSTED_PROXY_CIDRS`，`deploy/oracle-1/docker-compose.yml` 就是这样配置的。

`ADMIN_PASSWORD` 为可选项：留空时不会创建管理员账号（已有数据库里的账号不受影响）；设置后首次启动会创建 `ADMIN_USERNAME` 对应账号。如果该用户名已被普通用户占用，不会自动提权；管理员已存在时也不会用它覆盖密码。创建完成后可以从 `.env` 中移除。部署后访问 Web 管理页面，使用该账号登录。勾选“保持登录 30 天”后，浏览器会保存 `HttpOnly` 会话 Cookie，服务端仅保存令牌摘要；退出登录或禁用用户会立即撤销对应会话。

V2 顶栏的“订阅链接”可以查看当前用户的地址。首次发布前，访问该地址会返回 HTTP 409。

```text
https://clash.910501.xyz/sub/用户自己的随机Token
```

## 使用流程

1. 启动服务并访问站点根路径。使用管理员账号登录，或在已开启注册的部署中创建普通账号。
2. 在“导入节点”选择“智能 YAML 导入”“订阅链接”或“分享链接”，粘贴内容并点击“导入节点”。V2 每份草稿最多 500 个节点，覆盖同名节点不占新增名额。全部重名时保留原输入，勾选覆盖后可以重试。
3. 在“节点管理”核对节点和链式代理的上游，在“规则与全局”选择内置规则或“无基础规则”。旧版 lhie1 草稿保存时会迁移到内置规则。
4. 在“校验与发布”点击“校验草稿”，检查生成的 YAML 和发布差异，再点击“发布当前草稿”。修改草稿会使上一次校验失效。只保存或校验草稿不会改变已发布订阅，即使切换了基础规则源。
5. 从顶栏复制订阅链接，导入 OpenClash 或其他兼容客户端。

升级时服务会自动为 SQLite 补充 `published_rule_type` 字段，记录发布时的规则来源。旧库仅保存了草稿来源，迁移时会根据已发布的规则列表识别成功发布且不含 `MATCH` 的自定义订阅。升级前建议按上文备份。如果工作台提示历史草稿损坏，请先恢复或备份原数据，确认覆盖后才会用当前可见内容替换草稿。

订阅地址格式：

```text
https://clash.910501.xyz/sub/用户自己的随机Token
```

如果订阅客户端或 CDN 对无扩展名路径兼容性不好，也可以使用等价的 YAML 路径：

```text
https://clash.910501.xyz/sub/用户自己的随机Token/config.yaml
```

诊断接口只返回非敏感统计，适合排查 OpenClash 是否拉到可用配置：

```text
https://clash.910501.xyz/sub/用户自己的随机Token/diagnostics
```

## Nginx反向代理配置

部署后需要配置 Nginx（或 OpenResty）反向代理，将公网入口统一转发到 FastAPI。**这是最常见的部署问题**：如果配置错误，订阅链接会返回 HTML 页面而非 YAML 配置。

### 关键说明

本服务包含两个独立的 Web 服务：
- **FastAPI V2**：端口 8000，负责公网根页面、`/api/`、`/v2`、`/sub/`、`/ruleset/` 和 `/health`
- **Streamlit 回滚后端**：端口 8501，仅保留为本机直连的快速回滚入口；生产反代不公开转发到 8501

生产反代必须将根路径和下列所有路径转发到 FastAPI 端口（8000）。8501 建议只监听 `127.0.0.1`，需要回滚时再把公网根路径临时切回 8501，并同时保留 Streamlit 所需的 WebSocket 头；不要把未配置的 Streamlit 页面误当作 V2 API。

### Nginx 配置示例

```nginx
server {
    listen 443 ssl;
    server_name clash.910501.xyz;

    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    # V2 根页面（FastAPI 端口 8000）
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # FastAPI JSON API（端口 8000）
    location /api/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # FastAPI 订阅 API（端口 8000）
    location /sub/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }

    # 规则集缓存接口（端口 8000）
    location /ruleset/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }

    # 精确健康检查，避免被其它前缀规则截获
    location = /health {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
    }

    # V2 页面（FastAPI 端口 8000）
    location = /v2 {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
    }
    location /v2/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
    }
}
```

Streamlit 回滚后端不需要额外的公网 location。确认它只绑定本机后，可在服务器上直接访问 `http://127.0.0.1:8501`；若必须临时切换公网根入口，应恢复带 WebSocket 升级头的 Streamlit 反代，并在回滚完成后再次执行 OpenResty 配置检查。

### 常见问题

| 问题 | 原因 | 解决方案 |
| --- | --- | --- |
| 订阅链接返回 HTML 页面 | `/sub/` 被转发到 8501 | 确保 `/sub/` 转发到 8000 端口 |
| 规则集链接返回 HTML 页面 | `/ruleset/` 被转发到 8501 | 确保 `/ruleset/` 转发到 8000 端口 |
| 规则集链接返回 503 | 服务端缓存尚未下载完成 | 等待后台更新完成，或检查容器网络能否访问 GitHub Release |
| OpenClash 无法拉取订阅 | 反代配置错误 | 检查 Nginx 日志，确认 `/sub/` 返回 `application/x-yaml` |
| 普通脚本测试返回 403 / Cloudflare 1010 | CDN 浏览器完整性检查拦截了默认脚本 User-Agent | 用 OpenClash、mihomo、浏览器或显式设置 User-Agent 测试；真实 OpenClash 拉取应返回 `application/x-yaml` |
| 客户端只看到内置 Global | 订阅内容不是有效 YAML，或缺少 `proxy-groups` | 在“校验与发布”检查节点、策略组和校验结果，修正后重新发布 |
| OpenClash 报 mihomo 字段错误 | 节点字段不符合 mihomo 规范 | 生成器会先规范化节点，再调用 mihomo 内核校验；校验失败不会保存订阅 |
| Streamlit 回滚入口无法正常交互 | 回滚反代未保留 WebSocket 升级头 | 切回 8501 时恢复 Streamlit 的 WebSocket 配置；V2 FastAPI 根页面不依赖该连接 |
| **双 UI 并发编辑** | **整草稿最后写入覆盖** | **同一份草稿的多个浏览器标签/窗口会最后写入获胜**（与现有 Streamlit UI 行为一致）；README 已注明，避免多标签页冲突 |

## mihomo 内核校验

Dockerfile 对 AMD64 和 ARM64 的官方发布包分别执行固定 SHA256 校验。V2 默认在校验和发布时生成配置并运行内核检查。发布失败会保留上一份可用订阅。

本地开发如果暂时没有安装 mihomo，可以显式关闭内核校验：

```bash
MIHOMO_VALIDATE_ENABLED=false streamlit run src/web_app.py
```

生产环境不建议关闭该选项，否则 OpenClash 只能在导入后才暴露配置错误。

### 内核自动更新

分两层，第二层只在服务器上配置了 cron 时生效：

1. GitHub Actions 的 [`mihomo-update.yml`](.github/workflows/mihomo-update.yml) 每天北京时间 02:17 检查 MetaCubeX/mihomo 正式版。只升级同一主版本、发布已满 24 小时的版本；自行下载 amd64 与 arm64 资产计算 sha256，并与 GitHub 公布的 digest 核对。随后构建镜像、用新内核校验样例订阅、跑单元测试，全部通过才把 `Dockerfile` 的改动提交到 `main`，并触发镜像发布。主版本号变化（例如 v2）不会自动升级。
2. 服务器每天运行 [`deploy/oracle-1/auto-update-mihomo.sh`](deploy/oracle-1/auto-update-mihomo.sh)。只有 `origin/main` 新增的提交仅改了 `Dockerfile` 里的 `MIHOMO_*` 参数时才自动部署；`main` 上有其他未部署的代码，或服务器源码有本地改动时，一律跳过并写日志，需要人工部署。部署顺序：打回滚镜像（保留最近 5 份）→ 构建 → 用新内核只读校验全部已发布订阅 → 切换容器 → 等待健康检查。任一步失败都会恢复旧镜像和旧源码。

```bash
# 服务器 crontab（北京时间每天 04:30）
30 4 * * * /opt/clash-config-gen/deploy/oracle-1/auto-update-mihomo.sh >> /var/log/clash-config-gen-mihomo-update.log 2>&1
# 只检查不部署
DRY_RUN=1 /opt/clash-config-gen/deploy/oracle-1/auto-update-mihomo.sh
```

新账号在首次发布有效节点前，订阅接口返回 HTTP 409。导入、手动保存和发布配置都会拒绝大小写不敏感的 `type: masque` 节点。

如果修改了 docker-compose.yml 中的端口映射（例如将 8000 映射到 8502），需要同步修改 Nginx 配置中的 `proxy_pass` 地址，并继续保持 `127.0.0.1` 绑定。

## 手动添加节点

在“节点管理”点“手动添加节点”，弹窗中先选协议类型，再填节点名称、服务器地址、端口和协议参数。切换协议时，弹窗会分别保留各协议的输入。保存只提交当前协议的内容。点“取消”、右上角关闭按钮或按 Esc 会丢弃本次未保存的输入。已有节点可通过卡片上的“编辑”修改，原始 YAML 模式仍可用。

## 双协议回落模式

同一台 VPS 同时部署 UDP 类协议（Hysteria2、TUIC 等）和 TCP 类协议（AnyTLS、VLESS、Trojan 等）时，可以把它们合成一个 VPS 回落组。开关、默认主用协议和合并都在“节点管理”页的 **VPS 回落组** 区完成（全局设置里不再有这一项）：

- **合并建议**：系统按 `server` 地址找出同时有 UDP 类和 TCP 类节点的 VPS，在卡片区上方提示“发现 N 台 VPS 可以合并”。点“开启并合并”（或开启后点“全部合并”）才会写入草稿，不会悄悄合并。建议的组名取节点名的公共前缀，例如 `Ali-1/HK-HY2` 和 `Ali-1/HK-AnyTLS` 建议为 `Ali-1/HK`；没有公共前缀时用 server 地址。server 比较时忽略大小写和 IPv6 方括号。
- **卡片编辑**：每台 VPS 一张卡片，排第一的成员是“主用”，其余是“备用”。拖动成员或点“设主用”调整主备，成员行的“编辑”打开节点表单，点组名直接改名（不能与节点或其他组重名），点“移出”去掉成员，点“拆分”解散整组。用“添加节点到该组”或“新建 VPS 组”可以手动合并，server 地址不同的节点（例如一个写域名、一个写 IP）也能放进同一组。
- **组合多台 VPS**：已有至少两个有效的 VPS 回落组时，在上方的“多 VPS 回落组”区域点“新建组合”，把新卡片改名为 `ALI`，再从“添加 VPS 组”依次选择 `ALI1`、`ALI2`、`ALI3`。组合会直接包含三台 VPS 的全部协议节点。右侧“客户端顺序”默认同时显示 `ALI`、`ALI1`、`ALI2`、`ALI3`，各入口可独立排序。
- **自动优选**会在组合内直接检测所有协议节点，按全局测速间隔检查（默认 60 秒）。组合固定使用 `url-test` 和 50 毫秒切换容差，其他节点比当前节点快超过 50 毫秒才切换。当前节点探测超时（2 秒）或不可用时，改用可用节点。各台 VPS 原组仍按各自主备顺序回落。旧组合重新校验、发布并更新客户端订阅后生效。
- **整组测速**请在客户端打开组合本身的测速入口。Mihomo 的 `/group/ALI/delay` 会检测全部直接成员，在 `Proxy` 中对单个入口调用 `/proxies/ALI/delay` 只测一次出口。不同客户端的按钮行为可能不同。
- **保留原组**：组合引用原组，调整原组的协议顺序或改名会同步到组合。拆分组合不改变各台 VPS 的设置。即使所有节点都离线，仍可选中标有“离线”的原组。每个原组至少需要两个已配置的节点，只能加入一个组合，组合不能再嵌套。有效原组不足两个时，组合暂不生成。原组仍保留在 YAML 中，供链式代理或自定义规则引用。
- **节点健康**：节点页里每个节点（包括 VPS 组里的成员）前面有一个小圆点。绿点表示可用，红点闪烁表示不可用；VPS 组标题上的圆点在主用可用时为绿色，主用不可用但备用还能用时为黄色（已回落），全部不可用时为红色；灰点表示正在检测或还没检测。检测在服务器上临时启动 mihomo，经每个节点真连固定的测试地址（`https://www.gstatic.com/generate_204`，5 秒超时），判定标准和客户端 url-test 一样。停在节点页时每 60 秒检测一次，也可以点右上角的「立即检测」。检测从部署服务器发出，只代表节点服务本身在运行，不代表你本地网络一定能连上。server 是本机、内网等地址的节点不检测，显示空心圆。IPv6 节点需要容器有 IPv6 出口，`deploy/oracle-1/docker-compose.yml` 已为默认网络开启 IPv6；如果部署环境没有 IPv6，纯 IPv6 节点会显示空心圆（未检测），不会误判为不可用。可用环境变量 `NODE_HEALTH_ENABLED=false` 关闭。
- **链式代理**：节点之间直接循环引用会阻止发布。首选策略组成员可能形成循环时，校验会提示检查上游选择。健康检测使用策略组的首个可检测成员，遇到缺失的上游或循环时显示“未检测”，不会删掉上游改测直连。
- **卡片内容**：VPS 组卡片和单节点卡片一样宽，只显示协议的 UDP / TCP，不显示地址、端口和来源；鼠标停在节点名上可以看到地址。
- **客户端顺序窗口**：节点页右侧的小窗口列出组合、VPS 组和单节点。拖动行或点 ↑ ↓ 调整，窗口里从上到下就是 `Proxy`、AI Suite 等分组里的顺序，「单协议节点」入口固定在最后。鼠标移到某一行会高亮对应卡片，点一下会滚动到那张卡片。窗口宽度不足 1100 像素时收成标题旁的「排序」按钮，点开是从右侧滑出的抽屉。没开启双协议回落时窗口照样可用，这时每行都是单节点。
- **删除和一键恢复**：点某行的“删除”只移除该入口，原节点、回落关系和自定义规则引用仍保留。例如只想在 `Proxy`、自动测速和应用分组里看到 `ALI`，可以删除三个原组的入口。至少保留一个入口。“一键恢复”会将所有移除项放回原位，保留其他入口的排序。修改会自动保存到草稿，重新发布并更新订阅后在客户端生效。
- **排序规则**：单节点和原组按节点列表排序。组合默认排在首个原组前，手动排序后单独保存位置。VPS 组出现在它第一个成员的位置，拖动卡片左上角的六点手柄到另一张 VPS 卡片上，或聚焦手柄后按方向键，便可调整组的顺序。单节点、组合和搜索未匹配的卡片保持原位。右侧客户端顺序同步更新，组内主备顺序不变。需要跨单节点移动时，使用右侧排序窗口。
- **保存方式**：确认后的分组保存在草稿的 `global_config.dual_protocol_groups` 里，记录组名和主备成员，生成时按卡片来。节点改名时组成员自动同步；VPS 组改名时，指向它的链式代理也会同步。成员不足 2 个的组保留在卡片里，但生成订阅时跳过。
- **单节点区**：开启后，没有加入任何 VPS 组的节点显示在下方“单节点”分隔标题之后，并带“单节点”标记；已入组的节点只出现在上面的卡片里。点“关闭回落”后分组保留但暂不生成，所有节点回到单节点区。
- **默认主用协议**：VPS 区右上角的“新组 UDP 主用 / 新组 TCP 主用”只决定新合并的组里哪种协议排第一；已合并的组以卡片顺序为准。主用的健康检查失败（例如 UDP 被阻断）后，新连接改走备用，恢复后自动切回。
- **老账号**：在这个功能上线前就开启了双协议回落的账号，草稿里还没有确认过的分组，生成时沿用按 server 自动合并的结果，节点页也直接把这些建议显示成卡片。这时生成的订阅与之前完全一致（VPS 组仍按节点列表位置穿插）。第一次编辑卡片（改名、设主用等）时才写入草稿，确认分组不会改变订阅里的顺序。
- **策略组结构**：`Auto - UrlTest` 在可见入口之间测速，顺序与客户端顺序窗口一致；`Proxy` 和各应用分组（Netflix、AI Suite、Youtube、Global TV 等）列出客户端顺序中保留的组合、VPS 组和单节点，最后再加一个「单协议节点」入口。已合并的原始节点收进紧跟在 `Proxy` 后面的「单协议节点」子分组，需要强制某个协议时，先在对应分组里选「单协议节点」，再在子分组里选具体节点。注意子分组只有一份，在里面选的节点会同时作用于所有选了「单协议节点」的分组。可见组合会显示在支持的客户端分组列表里，方便整组测速。原 VPS 组和从客户端顺序删除的组合带 `hidden: true`，支持该字段的面板（zashboard、metacubexd 等）不会在分组列表里单独显示它们，但它们照常工作、也照常能被选中。回落组追加在策略组列表最后。
- **切换时间**：回落组按“测速间隔”检查（默认 60 秒，超时 2 秒，空闲时也检查）。真实连接连续失败时 mihomo 也会提前触发检查。用真实 mihomo 实测，间隔设为 10 秒时，停掉 HY2 服务端约 10 秒后切到 TCP，恢复后约 26 秒切回。
- **自定义规则**：关闭本模式后回落组不会生成，改组名也不会同步自定义规则。自定义规则请指向 `Proxy` 等固定组，不要直接指向回落组。
- **限制**：已建立的连接不会迁移，会断开一次再走新协议。UDP 只是被限速、没有完全断开时，健康检查可能仍然通过，这时请在 `Proxy` 里手动选 TCP 节点。

## 分流规则与自动更新

项目默认使用 [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata) 的 `mihomo-ruleset` 规则集增强分流，并为 Google 保留独立策略组。例如：

| DustinWin 规则集 | 默认目标策略 |
| --- | --- |
| `ai.mrs` | `AI Suite` |
| `google.mrs`（MetaCubeX meta-rules-dat） | `Google` |
| `youtube.mrs` | `Youtube` |
| `netflix.mrs`、`netflixip.mrs` | `Netflix` |
| `disney.mrs` | `Disney Plus` |
| `max.mrs` | `HBO Max` |
| `spotify.mrs` | `Spotify` |
| `bilibili.mrs` | `Bilibili` |
| `media.mrs` | `Global TV` |
| `cn.mrs`、`cnip.mrs` | `Domestic` |
| `telegramip.mrs` | `Telegram` |
| `ads.mrs` | `AdBlock` |
| `game-download.yaml`（本项目维护） | `DIRECT` |
| `ai-extra.yaml`、`ai-extra-ip.yaml`（本项目维护） | `AI Suite` |
| `gfw.mrs`、`proxy.mrs`、`tld-proxy.mrs` | `Proxy` |

Google 使用独立的 `Google` 策略组；YouTube 规则优先匹配 `Youtube` 策略组，不会被通用 Google 规则覆盖。

### AI 补充名单（内置 `ai-extra`、`ai-extra-ip`）

DustinWin 的 `ai.mrs` 只覆盖 AI 服务本身的域名。Claude 网页版和客户端还会连接支付（Stripe）、反欺诈（Sift）、监控（Datadog、Sentry）、功能开关（Statsig）、推送和身份核验（Persona）等第三方服务，这些请求如果走了别的出口，账号上就会同时出现两个地区的 IP。`ai-extra` 把这些域名统一指向 `AI Suite`，排在 `ai` 之后、`ads`、`google`、`proxy` 等大名单之前，所以原先被广告名单拦截的 Sift、Statsig 也会改走 AI 出口。Sentry、Datadog 这类通用监控平台只收录 Anthropic 用到的精确主机，其他网站的上报不受影响。

`ai-extra-ip` 是 Anthropic 自有网段（`160.79.104.0/21`、`2607:6bc0::/32`，ARIN 登记在 Anthropic, PBC 名下）的兜底，带 `no-resolve`，放在 IP 规则区域。云厂商的通用网段（例如网上流传的 `34.8.0.0/16`，属于 Google Cloud）不收录，否则会把大量无关流量拉进 AI 出口。

名单文件在 [`src/builtin_rulesets/`](src/builtin_rulesets/)，每条注明依据，随镜像发布，客户端每天检查一次更新。

### 游戏下载直连（内置 `game-download`）

`game-download` 是本项目维护的内置规则集，覆盖 Xbox、PlayStation、Nintendo Switch、Steam、Epic、Battle.net、EA、Ubisoft 的下载 CDN，默认目标 `DIRECT`。它排在 `applications` 之后，早于 `microsoft-cn`、`games`、`media`、`gfw`、`proxy`、`cn` 等大名单，所以即使 `Game`、`Microsoft` 组选了代理，下载流量也会直连。想让某个用户的游戏下载走代理，在“内置规则集目标”里把 `game-download` 改成对应策略组即可，不需要新增策略组。

名单文件是 [`src/builtin_rulesets/game-download.yaml`](src/builtin_rulesets/game-download.yaml)，随镜像发布，从 `/ruleset/dustinwin/game-download.yaml` 下载，客户端每天检查一次更新。维护时注意：

- 只写厂商专用主机名或子域，例如 `+.xboxlive.com.edgesuite.net`、`fg.microsoft.map.fastly.net`。不要写 `+.gcdn.co`、`+.fastly.net`、`+.akamaihd.net`、`+.edgesuite.net` 这类公共 CDN 后缀，否则大量海外网站会被带成直连。
- `cl-glcb907925.gcdn.co` 是 G-Core 分配给微软的编号主机名，以后可能会变。发现 Xbox 下载又走了代理时，在路由器连接列表里找实际下载主机名，按原样补进名单。
- 只做分流，不做 DNS 映射或 Hosts 改写：Xbox 国内 CDN（`*.xboxlive.cn`）只接受 `.cn` 主机名，把 `.com` 下载域名解析到 `.cn` 的 IP 会返回 403。
- 内置之前上传的同名私有规则集 `game-download` 由内置版本接替（仅限内置规则源；“无基础规则”模式下照常保留）：生成订阅时不再写入，旧草稿下次保存时自动移除。旧私有规则集设置的目标不会迁移，需要非 `DIRECT` 时到“内置规则集目标”里重新设置。

自动更新分两层：

- 客户端按各自的 `rule-providers.interval` 更新。默认上游规则每 7 天更新，随项目发布的补充名单每 24 小时检查一次。
- 服务端启动后下载上游规则到 `ruleset/dustinwin/`，再按 `RULESET_UPDATE_INTERVAL` 全量刷新。下载失败的文件分别在 1 分钟、5 分钟、30 分钟后重试，之后每小时重试。MetaCubeX 的原始文件地址请求失败时，会尝试同仓库同分支的 GitHub Contents API。

生成订阅时默认优先引用本服务缓存地址：

```text
https://你的域名/ruleset/dustinwin/ai.mrs
```

首次下载完成前，对应接口返回 HTTP 503。更新时先检查内容格式，默认还会用镜像内的 mihomo 解析 MRS。下载或校验失败时，旧缓存继续提供服务。

相关环境变量：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `RULESET_CACHE_ENABLED` | `true` | 是否启用服务端规则集缓存 |
| `RULESET_UPDATE_INTERVAL` | `604800` | 服务端缓存更新间隔，单位秒 |
| `RULESET_CACHE_DIR` | `/app/ruleset/dustinwin` | 容器内规则集缓存目录 |

关闭服务端缓存可设置 `RULESET_CACHE_ENABLED=false`。重新发布后，新配置会使用各规则集的上游地址，包括 DustinWin、MetaCubeX 和本仓库的补充名单。

V2 上传的自定义规则集会保存为用户隔离的内容哈希版本，并以带当前订阅 Token 的 HTTP provider 写入订阅 YAML。规则集 URL 只允许对应用户的当前 Token 访问；重置 Token 后旧规则集 URL 和旧订阅立即失效，新订阅会物化为新 URL。草稿移除不会立即删除物理版本，发布成功后才会按“当前草稿引用 + 已发布 YAML 引用”安全清理旧版本；旧草稿中的 `./ruleset/<alias>.<ext>` 全局兼容路径保持可读且不会被迁移。

## onekey 协议兼容

在 VPS 上运行 `x export`，把输出粘贴到“智能 YAML 导入”中。首行带 `# onekey-export` 标记时，默认勾选“覆盖同名节点”。同一台 VPS 重置凭据后重新导入会就地更新，保留节点顺序和策略组引用。

| 协议 | 已适配字段 |
| --- | --- |
| VLESS Reality | `uuid`、`tls`、`flow`、`servername`、`reality-opts`、`client-fingerprint`、`smux.brutal-opts` |
| VLESS XHTTP Reality Enc | `uuid`、`network: xhttp`、`xhttp-opts`、`encryption`、`alpn`、`servername`、`reality-opts`、`client-fingerprint`（客户端内核需 v1.19.22 或更高） |
| TUIC v5 | `uuid`、`password`、`sni`、`alpn`、`udp-relay-mode`、`congestion-controller` |
| Shadowsocks 2022 | `cipher`、`password`、`udp` |
| TrustTunnel | `username`、`password`、`sni`、`fingerprint`、`quic`、`alpn`、`health-check`、连接池及拥塞控制参数 |
| AnyTLS | `password`、`sni`、`alpn`、`client-fingerprint`、`skip-cert-verify`、`ech-opts` |
| VMess WebSocket | `uuid`、`alterId`、`cipher`、`tls`、`network: ws`、`ws-opts.path`、`ws-opts.headers`、`smux.brutal-opts` |
| Hysteria2 | `password`、`sni`、`alpn`、`ports`、`hop-interval` |

导入时会做基础校验：

- 节点必须包含 `name`、`type`、`server`、`port`。
- 端口必须在 `1-65535` 范围内。
- 重名节点默认跳过。勾选“覆盖同名节点”后就地替换。节点名称与实际生成的策略组或内核保留策略重名时需先改名。
- 分享链接可识别 SS 的 IPv6、SIP002 末尾斜杠和常用 obfs、v2ray-plugin 参数，保留 VMess 的 TLS、SNI、H2、WebSocket 或 gRPC 配置。遇到不支持的 SS 插件参数时请使用 YAML。

### XHTTP 单流接收窗口

在 VLESS 节点中选择 XHTTP，然后设置「HTTP/2 单流接收窗口」。默认不写入此字段。可选 4、8、16、32 MiB 或自定义字节数，例如 16 MiB 对应 `16777216`。导入的非预设值和显式 0 会保留，切回「内核默认」将删除主窗口字段。

该选项仅对 mihomo v1.19.35 及以上客户端的 HTTP/2 生效。若 YAML 中另有 `xhttp-opts.download-settings.max-receive-buffer-per-stream`，下载方向优先使用该值，0 表示恢复内核默认。窗口越大，活跃流的潜在内存开销越高，建议根据线路实测选择。

### TrustTunnel 导入

可以粘贴 onekey 的单节点 YAML、整份 `x export` 或单地址静态 `tt://?` 链接。含订阅地址、多端点或不兼容 TLS 扩展的链接会提示改用 YAML。链接包含登录凭据，勿公开分享。

H2 使用 TCP，H3 使用 UDP。V2 表单切换 QUIC 会联动 ALPN，保存后同步更新回落组传输类型。自签证书请保留服务器导出的 SHA-256 指纹。该值与浏览器客户端指纹相互独立。更换证书后需要更新节点。

### TCP Brutal 与多路复用 (smux) 使用指引

own-rules 有两条 Brutal 路径，可以同时存在：

- **smux 协商（VLESS Reality、VMess 默认）**：`x export` 的这两种节点自带 `smux.brutal-opts`，导入后原样保留。服务端已加载 Brutal 模块时，下载方向由服务端按协商带宽发送。客户端没有模块只影响上传方向，只留一条 debug 日志，连接照常（mihomo v1.19.33 实测）。带宽默认 1000 Mbps，请在服务端 `x` → 节点配置管理 → TCP-Brutal 按实际带宽修改后重新导入。
- **服务端内核规则（`x brutal add <客户端IP> <带宽>`）**：只在服务端设置，对原生 TCP 连接生效，客户端不用配置。VLESS XHTTP 只能走这条：XHTTP 自带多路复用，再配 smux 时 Brutal 协商报 `nested multiplexing`，连接失败。

Vision 与普通 smux 仍然互斥：不带 Brutal 的 smux 对 Vision 没有意义，还可能连不上 Xray 服务端，导入时会自动移除并提示。带 `brutal-opts.enabled: true` 的才保留。

smux 会让吞吐下降（同机回环实测 Vision 从约 108 MB/s 降到约 34 MB/s）。不需要 Brutal 时，用分享链接导入的节点不带 smux，服务端照常接受。

## GitHub Actions

推送主分支时，发布流程会运行后端测试、V2 和 Streamlit 浏览器回归，再用待发布镜像中的 mihomo 离线校验多协议和双协议回落样本。

```text
.github/workflows/docker-publish.yml
```

触发规则：

| 触发方式 | 行为 |
| --- | --- |
| 推送到 `main` | 构建并发布 `main`、`latest`、`sha-*` 镜像标签 |
| 手动执行 workflow | 手动构建并发布镜像 |

发布完成后，服务器只需要执行：

```bash
docker compose pull
docker compose up -d
```

## 目录说明

```text
src/
  api.py              # FastAPI 工作台、订阅和管理接口
  web_app.py          # Streamlit Web UI
  storage.py          # SQLite 持久化
  auth.py             # 用户认证与密码哈希
  importers.py        # YAML / 分享链接导入解析
  config_builder.py   # Clash 配置生成与校验
  config_defaults.py  # Web 与配置生成流程共享的 OpenClash 默认配置
  clash_meta_gen.py   # 策略组生成逻辑
  node_builder.py     # 节点表单和手动构建逻辑

docker-compose.yml           # 开发/自建模板（本地 build，非生产部署文件）
docker-compose.prod.yml      # 使用 GHCR 镜像的部署示例，镜像标签由 IMAGE_TAG 指定
deploy/oracle-1/             # 作者生产环境（Oracle1）的 compose，仅供参考
design/                      # V2 工作台，FastAPI 的 / 和 /v2 共用此入口
.github/workflows/           # GitHub Actions 构建发布流程
```

## 安全注意

- `ADMIN_PASSWORD` 不要使用示例值；不需要预置管理员时保持为空。
- 生产环境建议把镜像标签固定为 `sha-<提交短哈希>`（`docker-compose.prod.yml` 通过 `IMAGE_TAG` 指定），确认新版本正常后再升级。
- `data/` 目录包含 SQLite 数据库，不要提交到 Git。
- `.env` 包含管理员密码和 CSRF 密钥，不要提交到 Git。
- `.vscode/` 属于本地编辑器配置，不纳入版本库。
