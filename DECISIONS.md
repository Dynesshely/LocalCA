# 决策记录（DECISIONS）

本文件记录**已经拍板的取舍**及其理由，避免同一问题反复讨论。按时间倒序。

> 约定：每条决策注明「谁定的」与「怎么改」。由 AI 按报批默认值执行、用户尚未逐条确认的，
> 明确标注为「agent 默认」，方便你随时推翻。

---

## 2026-11-16 · 自动升级与迁移纪律

| # | 决策 | 谁定的 | 理由 / 怎么改 |
| --- | --- | --- | --- |
| D66 | 启动入口统一为 `manage.py upgrade`：检测 pending → 写 SQLite 在线备份 → `migrate --noinput`；没有 pending 时完全不写备份、不碰数据库 | 用户明确要求（"migration 逻辑内置到应用中，用户无脑升级"） | `start.sh` 与 Traefik compose 不再直接调 `migrate`。备份用 SQLite 的 `backup()`（不是文件复制），写到 `localca_project/db/backups/db-<UTC>.sqlite3`，默认保留 5 份，只有成功后才清理旧份 |
| D67 | 备份失败就**拒绝迁移**；迁移失败则保留升级前备份并以非零退出让容器停住 | agent 默认 | 没有备份的自动迁移等于把回滚成本转嫁给用户。宁可容器起不来并给出备份路径，也不在不可恢复的数据库上继续跑 |
| D68 | CI 增加 `makemigrations --check --dry-run`，并修正 Django CI 的测试目标为 `manage.py test LocalCA` | agent 默认 | 原 CI 从仓库根跑裸 `manage.py test`，实际发现 0 个测试并静默通过；两个门禁一起补上后，"模型变了但没 migration" 和 "测试根本没跑" 都会让 PR 失败 |
| D69 | 迁移纪律写进 `AGENTS.md` 与 `docs/MIGRATIONS.md`：同一个改动必须带 migration；已发布 migration 不改；数据迁移用幂等 `RunPython`；先加列/表再删；环境变量改名保留旧名 fallback；卷路径不得无迁移变更 | 用户明确要求（"后续所有变更都增加 migration 能力"） | 这是面向未来所有贡献者的规则，不是一次性改动。新增文档还给出备份布局、恢复步骤、CI 命令和失败处理 |
| D70 | 自动备份目前只覆盖 SQLite；非 SQLite 后端只提示"请自行做原生备份"，不假装已保护 | agent 默认 | 项目当前唯一支持的数据库是 SQLite；为未来的 PostgreSQL 等写一个不存在的自动备份路径会制造虚假安全感。真引入新后端时必须同时补它的备份方案 |

> 验收：`manage.py test LocalCA` 全绿（新增 `tests_upgrade` 6 项：无 pending 幂等、keep 校验、在线备份内容/权限、备份保留、pending 时先备份再迁移、备份失败拒绝迁移）；`makemigrations --check` 无变更；`manage.py upgrade` 在当前库上为 no-op；`start.sh` / `docker-compose-traefik.yml` 已改用 upgrade。

---

## 2026-11-15 · PAT、Bearer API 与 MCP Server

| # | 决策 | 谁定的 | 理由 / 怎么改 |
| --- | --- | --- | --- |
| D58 | PAT 就是**用户身份本身**：没有独立 scope，权限完全等于创建者；token = `lca_pat_` + 32 字节 urlsafe，库里只存 SHA-256、展示前缀、`last_used_at` 与 `revoked_at`，明文只在创建响应出现一次 | 用户明确要求（"以用户的 PAT 以用户的权限进行操作"） | 现有权限判断已经集中在 `can_manage_certificate` 与各 view 里，给 PAT 加第二套 scope 会制造第二个权限事实源。要缩小权限就改用另一个账号的 PAT；staff token 自然拥有 staff 能力 |
| D59 | PAT 管理（列表/创建/撤销）**只接受 session**，PAT 调用返回 403 | agent 默认 | 否则一个泄漏的 token 可以给自己续命或换一个新 token，撤销就失去意义。token 管理不是证书自动化的一部分 |
| D60 | 鉴权拆成两个 middleware：CSRF 之前按 `Authorization: Bearer` 放行 `/api/` 的 CSRF，Authentication 之后再把 token 解析成 `request.user` | agent 默认 | Django 默认先 CSRF 后 Authentication；PAT 请求没有 cookie，单靠一个 middleware 要么被 CSRF 挡住，要么被 Session 用户覆盖。会话请求的 CSRF 行为保持不变（有测试） |
| D61 | 不复制一套 API：现有 `/api/` 端点直接接受 PAT，token 自身走 `/api/tokens/` | agent 默认 | 复制端点会让权限、下载格式、错误结构出现两份实现；PAT 只是另一种认证方式，不应成为第二套业务 API |
| D62 | MCP 是**独立 stdio 进程** `scripts/localca_mcp.py`，只用标准库；PAT 从 `LOCALCA_PAT` 环境变量读取，`LOCALCA_URL` 指向实例 | 用户明确要求（"在 PAT 的基础上集成 MCP Server"） | 不把 MCP 塞进 Django 进程，AI 客户端可以单独拉起/回收它；无第三方依赖，符合项目"零新增依赖"的取向。stdout 只走 JSON-RPC，日志走 stderr |
| D63 | MCP 只暴露 9 个证书工具（列表/单查/签发 root/intermediate/leaf/续期/吊销/删除/签发者列表），不含 import、download、token 管理 | agent 默认 | 这些是用户要求的"证书相关 CRUD、Update"；import 是上传二进制、download 是流式文件，MCP 的 text content 不适合承载。需要时用 UI 或 HTTP API |
| D64 | 签名类操作（创建/续期/导入密钥）仍然要求**先在 UI 解锁 keystore**；MCP 不提供传递 keystore 口令的工具 | agent 默认 | 把口令交给 AI/客户端会扩大泄漏面；API 409 `vault_locked` 已经带 credential 名，MCP 只负责把这句话翻译成可执行提示 |
| D65 | 访问令牌页面放在 **Administration → Access Tokens**（`/tokens`），中英双语；明文只存在组件局部 ref，关闭即丢弃 | agent 默认 | 它是账号凭据，不是日常证书操作；与修改密码同组。明文不进 Pinia，避免"关掉弹窗还能在 devtools 里翻到" |

> 验收：`manage.py test LocalCA` **248 项**全绿（新增 `tests_pat` 12 项、`tests_mcp` 1 项；后者起真实的 `LiveServerTestCase` + 子进程 MCP，走完整 PAT → HTTP → vault → DB 链路）；i18n check **125/125**；变更文件 pylint **10.00/10**；`pnpm build` 通过（`TokensView` 独立分包）。
> 改法：PAT 表在 `LocalCA/models.py` + `migrations/0006`；认证在 `LocalCA/middleware.py`；token 端点在 `LocalCA/api/tokens.py`；MCP 在 `scripts/localca_mcp.py`；接口与客户端文档见 `docs/API.md`、`docs/MCP.md`。

---

## 2026-10-17 · 项目洗澡，以及 api 包

| # | 决策 | 谁定的 | 理由 / 怎么改 |
| --- | --- | --- | --- |
| D55 | `api.py`（1609 行）拆成 `LocalCA/api/` 包，按端点**分级**分成 11 个模块；`__init__.py` 把每个 view 重新导出，`api_urls`／`urls`／测试继续用 `api.api_*` | 用户明确要求 | 单文件里靠六条横幅注释导航，找「导出格式表在哪」要先滚 1200 行。现在读层级 →`certificates`、签/续 →`issuance`、吊销/删除 →`lifecycle`、下载 →`downloads`，每个模块一个主题，最大的 `keystore.py` 也只有 300 行 |
| D56 | 拆分由脚本按 AST 行区间复制，**每个模块的 import 从它实际引用的标识符推导**，而不是手抄 | agent 默认 | 手抄 1600 行必然漏 import 或留下多余 import。脚本跑完后只需要人工处理三件事：两段属于「表」而非「函数」的注释（`CERTIFICATE_KINDS`、`DOWNLOAD_FORMATS`），以及函数体内的相对 import 需要多一层点 |
| D57 | 拆分同时合并两处重名工具：`_download_name` 与 `certificate_display_name` 完全相同 → 只留后者；`_download_kind` 是 `CERTIFICATE_KINDS` 的反查 → 变成 `common.kind_of()` | agent 默认 | 「同一个名字的两种写法」比重复代码更糟：读者会以为两者有区别 |

> 验收：**233 项**后端测试全绿；pylint 全仓 9.30/10、`api/` 包 9.85/10（只剩「测试缺 docstring」与复杂度阈值）；
> `manage.py check` 与 `makemigrations --check` 均无问题；三套浏览器验收
> `verify_ui` **28/28**、`verify_renew` **12/12**、`verify_keystore` **13/13** 均未回归。
> `api/__init__.py` 的 `__all__` 是这套拆分的契约：新增端点必须在这里导出，否则 URL 配置看不到它。

---

## 2026-10-09 · 证书更新（改 SAN 后重签）

| # | 决策 | 谁定的 | 理由 / 怎么改 |
| --- | --- | --- | --- |
| D49 | **续期 = 新签一张证书**，绝不改写原行：新序列号、新密钥对、继承 CN 与签发 CA；原证书以 `superseded` 吊销，并加 `renewed_by` 前向指针 | 用户明确要求 | 证书就是「当时签出来的那个东西」——原地改 SAN 或序列号会让所有已部署的副本描述一件从未存在过的事。原行保留字节 + 指向继任者，审计与「当前生效的是哪张」都还有答案 |
| D50 | **一张证书只能续期一次**（`renewed_by` 已设置 → 409，并给出继任者序列号） | agent 默认 | 否则同名下会堆出多张有效证书，运维无从判断该部署哪张。要继续续期就续期继任者，链条自然形成 |
| D51 | 续期时表单**允许沿用同名**（`CertificateForm(renewing=...)` 在唯一性检查里排除被续期那一行） | agent 默认 | `LeafCertificateForm` 本来就禁止重复 CN，而续期的定义就是同名。不排除自己会让每次续期都报「名称已被占用」 |
| D52 | 续期后的私钥**仍进原证书所在的凭证**（可用 `credential_id` 覆盖；明文/无凭证则落到默认凭证） | agent 默认 | 把证书归到「生产」凭证下的人，没有要求它搬家。签发要用的是**签发 CA** 的凭证，可能与存储凭证不同，两个 409 各自带自己的 `credential_id`，界面依次问、依次重试 |
| D53 | 已吊销的证书**也可以续期**，且**不覆盖**原有吊销原因 | agent 默认 | 因密钥泄露而吊销的证书，正是最该重签的那张；但「续期」不能变成洗掉吊销历史的手段，所以只补 `renewed_by`，不动已有的 RevokedCertificate |
| D54 | 层级卡片与叶证书表都放「更新」入口；已续期的行显示「已更新」chip，**不再提供**第二次续期按钮 | agent 默认 | 入口放在看得见证书的地方（层级页是主界面，叶证书表是管理界面）；而按钮一旦点了就消失，比点完再报错更诚实 |

> 验收：后端 **233 项**测试（新增 15 项：新序列号/新密钥且公钥与证书匹配、原行保留字节并 `superseded`、
> 重复续期 409、已吊销者保留原原因、CN 不可被请求改写、非本人 403（JSON）、无凭证 404、
> 签发凭证锁定时 409 且带 `credential_id` 且**没有**签出任何东西、有效期仍受中间 CA 约束、
> 继任者留在原凭证 / `credential_id` 可覆盖、双审计、坏 SAN 是 400 而不是 500）。
> 浏览器验收 `.scratch/takeover/verify_renew.py` **12/12**（叶子卡片有 Renew、CA 卡片没有、
> 弹窗预填原 SAN 与原有效期、提交后 SAN 生效、原行变 superseded+chip、继任者私钥可下载、
> 第二次续期界面不给且 API 409）；`verify_ui.py` 28/28、`verify_keystore.py` 13/13、
> `verify_fresh_vault.py` 7/7 均未回归。

> 顺带修掉两个真问题：① 叶证书表的 Actions 列在加入第 4 个按钮后会把 Delete 挤出表格（已改为换行，
> 四个按钮都可达）；② **密钥库对话框打开时会把自己提交按钮置灰**——`busy` 直接绑了 store 的
> `loading`，而弹窗自身的 `watch` 会触发一次库存刷新，落在那个窗口里的点击会被静默吞掉。
> 现在弹窗只把自己的请求算作 busy（`submitting`），后台刷新不再阻塞表单。

---

## 2026-10-06 · 密钥库：一个账号多个加密凭证

| # | 决策 | 谁定的 | 理由 / 怎么改 |
| --- | --- | --- | --- |
| D42 | **一个账号可以有多个「加密凭证」**：名称 + 口令 + 该口令包裹的根密钥；**每个私钥记录自己由哪个凭证包裹** | 用户明确要求 | 原来一个账号只有一个 vault root key，等于「拿到一个口令 = 拿到该账号全部私钥」。现在凭证才是操作者心里的单位（生产 / 实验），泄露或忘记一个口令的爆炸半径缩到该凭证。模型 `VaultCredential`；三张证书表加 `key_credential`（PROTECT，非空即已加密）；**任何密文都不重新加密**——密文只由根密钥派生，而根密钥没变 |
| D43 | 迁移 `0004` 把每账号原来的根密钥转成名为 **Default** 的凭证，并给该账号所有已包裹私钥打上它 | agent 默认 | 既有部署升上来行为完全不变。反向迁移只能表达「单凭证」账号，够用 |
| D44 | 解锁状态由**按账号**改为**按凭证**（内存里的 `unsealed` 以 credential id 为键），`VaultLocked` 带上是哪个凭证 | agent 默认 | 两个凭证是两个秘密，开一个不该顺带开另一个。所有 409 因此都带 `credential_id`/`credential_name`，前端（`ApiError.credentialId`）据此问**对的那个**口令，而不是猜 |
| D45 | 新增 **`/keystore` 页面**：上表管凭证（新建 / 解锁 / 锁定 / 设默认 / 改口令 / 重命名 / 删除），下表是全部私钥（状态、归属凭证、逐键「加密 / 迁移」） | 用户明确要求 | 「统一查看、管理证书私钥状态」。删除有私钥引用的凭证直接 409 并说明先迁移——按钮不该能一键删掉包裹密钥 |
| D46 | `/api/vault/*` **整体替换**为 `/api/keystore/*`，不保留兼容层 | agent 默认 | 唯一客户端就是这个 SPA，两套 API 只会多一处要维护的真相。测试里有一条断言旧路径现在返回 JSON 404 |
| D47 | 新私钥默认进**默认凭证**，请求可用 `credential_id` 指定其他；一个凭证都没有时返回 409（`credential_id: null`），界面弹「创建凭证」而非「验证口令」 | agent 默认 | 既保住「每个私钥对应一个凭证」，又不必给三个创建表单都塞下拉框；逐键改归属由 keystore 页面的 `assign` 提供（先解密再用目标凭证重加密，是迁移不是复制） |
| D48 | 创建凭证时**默认勾选把该账号已有的明文私钥一并加密**（`encrypt_existing`） | agent 默认（延续 D40） | D40 原来挂在「首次解锁」上；现在挂在「创建凭证」上，语义不变：口令一存在，明文才是那个需要解释的状态 |

> 验收：后端 **218 项**测试通过（新增 keystore API 14 项、模型测试改写）；无头浏览器两套——
> `.scratch/takeover/verify_keystore.py` **13/13**（建凭证并当场加密 5 把明文私钥、再建第二个凭证、
> 把某把私钥迁移过去、全部锁定后**只解锁其中一个**并确认另一个仍是 locked）；
> `.scratch/takeover/verify_fresh_vault.py` **7/7**（无凭证账号在建 CA 时弹「创建凭证」并顺带清扫明文）。
> 原有 `verify_ui.py` **28/28** 未回归。旧的 vault store 与解锁对话框已删除，全站只剩 shell 里这一个凭证对话框。

> 取舍：凭证口令彼此独立，所以「忘记口令」按凭证计——这是有意的；但如果关键 CA 私钥和实验私钥
> 混在同一个凭证下，仍会一起丢。界面因此把「哪个私钥属于哪个凭证」摆在第一屏，迁移只需两次点击。

---

## 2026-10-04 · 下载格式与语言选择控件

| # | 决策 | 谁定的 | 理由 / 怎么改 |
| --- | --- | --- | --- |
| D31 | **推翻「私钥只走 PKCS12」的旧决定**：新增 8 种下载格式，含**未加密 PKCS#8 私钥**与 `.crt`+`.key`+`chain.pem` 的 ZIP | 用户明确要求 | 旧决定（api.py 里有注释）是为了让「静态加密」有意义。但真实运维需要裸 `.key`（nginx 根本读不了带口令的私钥），不给的结果是运维在自己机器上跑 `openssl pkcs12 -nodes`——**没有审计、没有归属校验**。现在改为：明文导出必须**显式确认**（`confirm=true`，UI 是勾选框）、需登录、需本人证书、需密钥库已解锁、并写入审计日志。要回退就删 `DOWNLOAD_FORMATS` 里 `requires: 'confirm'` 的两项 |
| D32 | 下载格式表放在**服务端** `api.DOWNLOAD_FORMATS`，经 `/api/meta/` 下发，前端照它渲染菜单 | agent 默认 | 否则「菜单里有、后端没有」这类漂移只能靠人盯。测试里有一条断言每个格式都能 `reverse()`，另一条断言 `/api/meta/` 与表逐项一致 |
| D33 | `/api/download/<serial>/<format>/` **一个路由**同时服务公开与私有格式，公开格式仍**免登录**（原样保留） | agent 默认 | 公开证书本来就是给客户端取信用的；把 format 写进 URL 而不是一格式一路由，避免两处维护「哪些格式是公开的」 |
| D34 | 语言选择控件**先试原生 `<select>`，验收时被否，改为自绘 listbox**（小地球图标保留） | 用户要求 | 原生 select 的平台弹层既不跟随深色主题（`<option>` 上的类名只是给平台的建议），也吃不到圆角/border，与全站设计语言不一致。改成自绘后按 ARIA「select-only combobox」接线：焦点**始终留在按钮**上（`role=combobox` + `aria-expanded`/`aria-activedescendant`/`aria-controls`），弹层是 `role=listbox`，方向键/Home/End/Enter/Esc/Tab 自己实现。焦点不进弹层还有个好处：弹层周围不会出现浏览器默认焦点环（实测会盖在 border 上） |
| D35 | 顶层 shell 挂**唯一一个**凭证对话框，由 keystore store 驱动；各视图不再各带一份 | agent | 签名、导出、续期都会撞上锁定状态，原来每个视图都复制一遍 open/retry 逻辑。现在 `keystore.requestUnlock({ reason, credentialId, retry })` 一处收口，`ApiError.vaultLocked`／`credentialId` 一处识别（D44 之后还要问对是哪个凭证） |
| D36 | 下载菜单用 **Teleport + fixed 定位**，不用 `absolute` | agent | 它所在的卡片有 `overflow-hidden`（为了圆角标题条），表格又 `overflow-auto`——`absolute` 菜单只显示第一行就被裁掉（截图已证实）。`:style` 在这里只传几何坐标，与「配色不许走 style」的约定不冲突 |
| D37 | **管理员也导不出别人的私钥**，且这个拒绝要有自己的文案 | agent 默认 | 密钥库根密钥是**按账号**包裹的，没有托管/代管一说，用调用者自己的根密钥去解别人的密文必然失败。改之前它撞成 `Ciphertext failed authentication: wrong key or tampered data.`（409）——听起来像数据损坏，实际是权限边界。现在只对 `is_wrapped` 的证书先判归属并返回「属于其他账号」；`can_manage`（吊销/删除）保持原样，legacy 明文密钥也不受影响 |
| D38 | 开发实例上**密钥库口令 = 账号口令**（`admin`/`alice`/`bob` 统一为同一个值，见 `.scratch/seed_dev.py` 的 `PASSWORD`） | 用户要求 | 密钥库口令在产品里是真实存在的独立秘密（首次解锁自设、不可找回），但 scratch 实例上「三个账号三个没人记得的口令」只会把操作者锁在自己的演示数据外面——验收时就是这么被卡住的。`change_credential_password` 只重包根密钥，证书不用动；重建 dev 库后新账号的首次创建凭证也按这个值设置（D19）。**口令字面量不入库**：这台机器上的 dev 实例在局域网上可达，把账号口令写进公开仓库等于把登录方式一并公开 |
| D39 | 别人的私钥：服务端返回**说明性的 JSON 403**（不再抛 `PermissionDenied` 的 HTML 页），前端**直接不提供**那些格式 | agent 默认 | 旧行为是 `raise PermissionDenied` → Django 输出 HTML 403 → 客户端解析不了，toast 只剩「Download failed with status 403」，而且失败后**确认弹窗留在页面上**。现在：403 是 JSON（能显示句子）、`DownloadMenu` 对非本人证书把 4 个私钥格式置灰并写一行原因、`useCertificateDownload` 对非 400 的失败一律关掉弹窗（400 是「口令不合格」，弹窗正是改它的地方） |
| D40 | **首次设置密钥库口令时，顺手把该账号已有的明文私钥一并加密** | agent 默认 | 原来只有 `manage.py rewrap_keys` 会做，于是「设了口令却仍有一堆明文私钥」成了默认结局。口令一存在，明文就是那个需要解释的状态。实现上抽成 `keys.wrap_legacy_keys()`，管理命令与「创建凭证」接口共用（D48 把触发点移到创建凭证时）；逐条失败只记账不抛错（一条坏行不该让创建失败）。审计日志写 `Created keystore credential "X"; encrypted N existing private key(s)` |
| D41 | 开发种子**不再预置 admin 的密钥库口令**：`seed_screenshots.py` 之后跑 `.scratch/unvault_demo.py`（解包成明文 + 删根密钥 + 重启 dev server） | 用户要求 | 建 CA 必须解锁密钥库，所以种子脚本必然会替 admin 设一个口令——于是登录后弹的是「验证密钥库口令」，而用户要看的是「设置密钥库口令」（README 描述的首启流程）。改成种子后清空：admin 无口令、演示私钥为明文（卡片显示「密钥未加密」徽标），**第一次创建 CA 时弹「设置密钥库口令」，设完 D40 当场把 5 把明文私钥加密、徽标消失**。截图仍取自加密态，故 README 配图不变 |

> 顺带修掉一个真 bug：`api/client.js` 的 `download()` 只接受 `FormData`，传普通对象时请求体变成字符串 `"[object Object]"`，后端一律 400——**未加密私钥导出在浏览器里其实是失败的**，只有把文件真的落到磁盘才发现。现在 `download()` 与 `request()` 用同一套 body 规则。
>
> 验收：无头浏览器 **28/28**，其中包含一次真实下载落地——菜单 8 项、分组正确、未确认时按钮禁用、勾选后拿到 `BEGIN PRIVATE KEY` 的明文 PKCS#8、改用口令后同一文件变成 `BEGIN ENCRYPTED PRIVATE KEY`。后端 211 项测试（下载相关 20 项）。
>
> 语言弹层那一版回归过一次：原作者用原生 `<select>` 换来「白送的键盘可达性」，结果平台弹层在深色主题下仍是浅色、且没有圆角/border。重写成自绘 listbox 后，验收脚本里与之对应的三条也换成了真实交互（点开→点选项；再用 `KeyboardEvent` 走一遍方向键 + Enter），另加两条断言弹层的 `border-radius`/`border` 非零、以及深色页面上弹层背景确实变暗（用 canvas 取像素判断——Chrome 会把 `oklch()` 原样返回，字符串解析会读错）。

---

## 2026-10-04 · 界面改版与全站中英双语

| # | 决策 | 谁定的 | 理由 / 怎么改 |
| --- | --- | --- | --- |
| D22 | 前端 i18n 引入 **vue-i18n 11**（本项目第一个前端运行时依赖，除 vue/pinia/vue-router 外） | agent 默认 | 需求就是「全站 i18n」；vue-i18n 是 Vue 生态标准解，自带插值/复数/日期格式，自研等价物只会更差。要退回零依赖，就得自己实现 `t()` + 复数 + 日期格式化 |
| D23 | 词条**按命名空间拆成一文件一命名空间**（`messages/<locale>/leaf.json` 里最外层是 `{"leaf": {...}}`），由 `import.meta.glob` 自动合并 | agent | 让改动可以按功能并行、互不冲突；加功能 = 加文件，不用动任何索引。代价：命名空间写在文件里而非用文件名，**同名命名空间会被两个文件声明**，故 dev 构建会 warn |
| D24 | **服务端文案也用 gettext 翻译**，前端把当前语言放进 `Accept-Language` | agent 默认 | 否则「界面中文、报错英文」；Django 自带这条链路（`LocaleMiddleware` + `.po`），不引额外机制 |
| D25 | 后端词条**只翻译面向用户的文案**，`logger.*`、docstring、内部 `ValueError` 不译；**审计日志的 `details` 列不译** | agent 默认 | `details` 是动作发生时**写进数据库的散文**，不是渲染期文案；要译就得改存储结构（加迁移），不属于首批范围。代价：中文界面下审计详情仍是英文——见下方「待你决定」 |
| D26 | 表单校验错误新增 **`field_errors`（按字段名 keyed）**，`errors` 保留其「标签: 消息」给人看 | agent 默认 | 前端原先靠**匹配英文标签前缀** `"Common name: ..."` 把错误挂到输入框上——标签一翻译就失效。按字段名 keyed 后，语言与摆放彻底解耦。`errors` 保持原样，老调用方不受影响 |
| D27 | 全站**不再用 CSS 变量间接层**（`--surface-*` / `--text-*` / `--border-*` 全部删除），一律 Tailwind 工具类 + `dark:` 成对写 | 用户要求 | 原来 `style="background: var(--surface-card)"` 把真实颜色藏在标记之外，明暗两套主题无法在 diff 里对比。`@theme` 只保留 brand（深藏青）与 moss（苔绿）两个品牌色 |
| D28 | 布局改为**全高左侧栏 + 顶栏 + 独立滚动内容区**，`<h1>` 由顶栏统一承担，页面内不再重复 | 用户要求 | 侧栏与顶栏固定、只有内容滚动，长证书树才好读；路由的 `meta.titleKey` 变成 i18n key，顶栏与 `document.title` 同步 |
| D29 | SAN 输入改为**多行文本框**，服务端按 `[\s,]+` 切分 | 用户要求 | 一行一个域名是粘贴进来的天然形态。切分放宽到任意空白是**安全**的：合法 DNS 名与 IP 里都不含空白，所以更宽的切分不可能切断一个合法条目 |
| D30 | 站点标语在侧栏**折成两行而不截断** | agent | 截断后只剩 "Your own internal certificate ..."，等于没说 |

> 验收方式（`16/16` 通过，脚本在 `.scratch/takeover/verify_ui.py`，不入库）：无头 Chrome 实测——侧栏高度 == 视口高度、`main` 是唯一滚动容器、<lg 时侧栏收起并出现汉堡按钮、切中文后 `<html lang>`/顶栏标题/`document.title` 同步且写入 localStorage、6 个页面**没有任何 i18n key 漏成原文**；再真的用「第一行一个域名 + 第二行逗号分隔」提交一张叶证书，从 API 读回 SAN 为 4 项后删除。
>
> 界面截图已按新布局重拍（`screenshots/*.png`），并新增 `hierarchy-zh.png` 展示中文。中文截图需要 CJK 字体：本机与 CI 镜像都没有，截图时用 `.scratch/fonts/` 里的 Noto Sans SC + 自定义 `FONTCONFIG_FILE`（不入库）。

---

## 2026-10-03 · 部署时挂载目录的属主

| # | 决策 | 谁定的 | 理由 / 怎么改 |
| --- | --- | --- | --- |
| D20 | `start.sh` 在启动 Django 前**预检 `db/`、`db.sqlite3`、`staticfiles/` 是否可写**，不可写就打印路径 + 属主 + 运行 uid 并退出 | agent 默认 | 此前这类故障表现为六十行 Django traceback 被重启策略反复刷屏，而 SQLite 的措辞会把人引偏：**目录**不可写报 `unable to open database file`，**已存在的文件**不可写报 `attempt to write a readonly database`。用户送来的日志正是前者，而 README 旧文把两者都写成后者，属于文档错误。要回退就删掉 `check_writable` 那几处调用 |
| D21 | **不引入 root 入口脚本**（不采用「root 启动 → chown 挂载点 → su-exec 降权」这一通行做法） | agent 默认 | 那样任何挂载都能开箱即用，代价是容器以 root 启动。对签发私钥的 CA 来说方向反了（Dockerfile 里明确写了不为 root 设计）。宁可要求宿主上执行一次 `chown`。若将来明确要求免配置，再改这条 |

> 四种情形都用 Harbor 上那个 `latest`（`sha256:7cb353a0…`）在本机逐一实测过：
>
> | 环境 | 结果 |
> | --- | --- |
> | 具名卷（`docker-compose-harbor.yml`），全新 | ✅ 迁移、建库、collectstatic、gunicorn、HTTP 200 全通 |
> | 绑定挂载 `./db`，宿主目录不存在（docker 建为 root:root 0755） | ❌ `unable to open database file`、容器 restarting、nginx 502 |
> | 绑定挂载 `./db`，属主是操作者本人（1000:1000） | ❌ 同上 —— 所以问题不是「属主是 root」，而是「属主不是 10001」 |
> | 绑定挂载 `./db`，`chown -R 10001:10001` | ✅ 全通 |
>
> 也就是说：**镜像和具名卷都没问题**，只有「全新环境 + 绑定挂载」这个组合会踩。
> 预检已用重新构建的镜像复验：失败路径零 traceback，成功路径不受影响。

---

## 2026-09-28 · 证书导入功能

| # | 决策 | 谁定的 | 理由 / 怎么改 |
| --- | --- | --- | --- |
| D1 | **不做旧布局兼容代码**，一切以当前基准（镜像布局 `/app/localca_project`、密钥库、Vue SPA）为准 | 用户明确指示 | 旧部署走 README「Upgrading from an earlier version」的一次性升级路径，不在代码里长期背兼容分支 |
| D2 | 新增**导入证书**能力，尽可能多的格式 | 用户明确要求 | 见 README「Importing certificates」与 `SECURITY_AUDIT.md` 第 13 节 |
| D3 | **支持无密钥证书导入**（仅登记/吊销管理），代价是无密钥 CA 必须从签发菜单排除 | agent 默认 | 这是「尽可能多格式」的自然推论（PKCS#7 链本来就只有证书）。若要收紧，把 `import_service` 里无密钥的根/中间判为 `unsupported` 即可 |
| D4 | 查重：同指纹 → 跳过；同序列号不同证书 → 报冲突不导入；已有证书缺密钥而批次带密钥 → 补上 | agent 默认 | `serial_number` 在模型里全表唯一，无法自动解决，只能人工 |
| D5 | 格式范围：PEM / DER / PKCS#7(P7B,P7C) / PKCS#12 / ZIP；私钥含加密 PKCS#8 与传统 OpenSSL 加密 PEM | agent 默认 | 全部用既有依赖 `cryptography`，不新增依赖 |
| D6 | **JKS/JCEKS 不支持**，不引入 `pyjks` | agent 默认 | 本项目一直坚持「零新增依赖」；UI/README 给 `keytool -importkeystore` 转换指引。要原生支持就得接受一个新依赖 |
| D7 | **不加 schema 列**（不记「导入来源」，不出迁移 `0004`） | agent 默认 | 来源只进审计日志；若将来要按来源筛选，再加列 |
| D8 | 导入只能归自己名下，不能代他人导入；staff 仍可管理/扩展任意 CA | agent 默认 | 与既有 `can_manage_certificate` 语义一致；也堵住「往别人层级塞行」 |
| D9 | 导入是**两段式**（先解析出计划、再提交同一批文件），服务端不暂存上传物 | agent 默认 | 密钥材料不落盘、不跨请求存活 |

## 2026-09-28 · 部署与运行

| # | 决策 | 谁定的 | 理由 |
| --- | --- | --- | --- |
| D10 | 修复四个 compose 的卷挂载到新镜像布局（`/app/localca_project/{db,staticfiles}`），并让镜像 uid 可用 `--build-arg APP_UID/APP_GID` 覆盖 | 用户问题驱动（"换镜像能不能读旧数据"） | 旧挂载点会让容器**静默新建空库**且静态资源 404；实测证据见 `SECURITY_AUDIT.md` 12.2 |
| D11 | 回滚不承诺向后兼容：迁移只加列/加表，升级前必须先备份库 | agent 默认 | 未实测旧镜像读新 schema，不做没有证据的承诺 |
| D12 | 重启此前由已死会话 `session-a6520f68…` 持有的 `localca dev`（:18001）实例 | 用户明确点名授权 | 该实例加载的是改动前的代码，`/api/import/` 不存在；重启不影响任何活跃会话 |

## 2026-09-28 · 品牌标识（Logo）

| # | 决策 | 谁定的 | 理由 |
| --- | --- | --- | --- |
| D13 | mark = **盾牌内嵌「根 → 子节点」层级图** | 用户要求绘制，agent 设计 | 图形象征的正是本应用本身：信任锚（盾）+ 证书层级（根/中间/叶）。配色直接用既有 token：盾 `--color-brand-50`、图形 `--color-moss-600`，不引入新颜色 |
| D14 | 顶栏用**内联 SVG 组件**（`BrandMark.vue`）而非图片文件 | agent 默认 | 跟随 CSS 变量（改 token 即改色）、不额外发请求、任意尺寸都清晰 |
| D15 | favicon 提供 **SVG 主用 + ICO 回退**（16/32 两尺寸，PNG 载荷） | agent 默认 | 现代浏览器用 SVG，ICO 给只认 `/favicon.ico` 的客户端；ICO 内图形笔画**比顶栏版更粗**，否则 16px 下会消失 |
| D16 | 未采纳的候选：V 形三点（小尺寸读成笑脸）、空心节点、三子节点（16px 糊成一团）、纯锁孔（只说"锁"不说"CA"）、描边盾（浅底消失） | agent 设计过程 | 对比图 `.scratch/takeover/logo-candidates*.png`，最终验收图 `.scratch/takeover/logo-acceptance.png` |

> 顺带修掉一个真实缺陷：新建的 `frontend/public/favicon.svg` 继承了工具默认的 `600`
> 权限，而 Docker 部署里 nginx 以另一个 uid 读共享静态卷 —— 那份 favicon 会读不到。
> 已改为 `644`。**凡是被静态服务直接读出的文件都要注意权限**，`git` 不跟踪 644/600 的差异。

## 2026-10-03 · 前端缓存与 README 配图

| # | 决策 | 谁定的 | 理由 |
| --- | --- | --- | --- |
| D17 | Vite 产物改为**内容哈希**命名（`assets/[name]-[hash].js|css`） | 用户要求 | 此前产物名固定为 `app.js`，重建后浏览器仍用缓存，新界面必须硬刷新才出现；哈希后旧 URL 直接 404，不可能再命中陈旧缓存（`index.html` 由 Vite 生成并带哈希名，Django 的 `spa_index` 直接渲染它，所以不需要 manifest） |
| D18 | README 配图全部换成 fork 后的真实界面：无头 Chrome 截取、**1920×1080**、存 `screenshots/`，并删除 4 张上游旧图 | 用户要求 | 旧图是上游 django+bootstrap 模板时代的界面，其中一张还是与本项目无关的 Safari/AdGuard 截图。新图为 `hierarchy-light`（首图）、`create-ca`、`create-leaf`、`import`、`hierarchy-dark` |
| D19 | 截图用的演示数据建在 dev 库里：**`admin`** + `Homelab Root CA` → `Homelab Services Intermediate CA` → 3 张叶证书（`grafana` 已吊销）；脚本以 staff 身份运行时**先清空整个盘面** | agent（属主 2026-10-04 由 `bob` 改为 `admin`） | 需要「私钥已加密」的真实观感。属主改成 `admin` 是因为验收者用自己登录的账号就该能直接导出私钥，不必切到第二个账号去找口令；密钥库口令的处理见 D19 之后新增的 D41（种子跑完要 `unvault`）。`is_staff` 时清空全部是为了**可复现**——残留别人的根，截图就变成另一张图了 |

> 本轮发现一个真实的**开发流程陷阱**（已写进 README 的开发步骤）：Django 5.2 默认使用
> **cached template loader**，依赖 autoreload 在模板文件变化时清缓存；而本项目的 devctl 命令是
> `runserver --noreload`，所以**每次 `pnpm build` 之后必须重启 dev server**，否则它继续发出上一次
> 构建的资源名（表现为浏览器 404 `app.js`、页面只剩顶栏底栏）。这与"浏览器缓存旧 `app.js`"是两个
> 独立原因，D17 只根治了后者。

> 截图生成脚本在 `.scratch/takeover/shoot_pages.py`（`.scratch/` 不入库，避免给 CI 的 pylint 添负担）。
> 需要纳入仓库的话说一声。

## 待你决定

* D6：要不要原生支持 JKS（需要新增依赖）。
* D3：无密钥证书是保留（现状）还是收紧为不支持。
* `rewrap_keys --password` 是否改为从 stdin/环境变量读取（目前会进 shell 历史）。
* D20 的预检要生效必须**重建并推送新镜像**（现有 `latest` 里没有这段）。要现在推就说一声。
* D25 的后果：中文界面下**审计日志的 `details` 列仍是英文**（它是入库时的散文）。要一并本地化，
  需要给 `AuditLog` 存「模板 key + 参数」而不是渲染后的句子，要迁移 `0004`；说一声我就做。
* 前端目前**没有测试框架**（无 vitest），i18n 一致性只能靠 `.scratch/audit_frontend_i18n.py` 手动跑。
  要不要引入 vitest 把这套检查变成 CI 的一部分？
