# Brotato（appId 1942280）创意工坊模组：静态扫描调研

- 日期：2026-12-02
- 范围：`~/.local/share/Steam/steamapps/workshop/content/1942280/` 下的 500 个条目（498 个 `.zip`，2 个 `.pck`）。
- 方法：只读分析。zip 用 Python `zipfile` 直接读入内存，不解压到可运行位置；`.gd` 做注释与字符串感知的逐行匹配；`.pck` 按 Godot 3 格式解析文件表。没有运行任何模组或游戏，没有联网，没有执行模组里的任何内容。
- 结论的性质：下列都是“能做什么”的代码证据（条目号、文件、行号、匹配的 API），不是恶意判定。
- 中间脚本与结果保存在会话草稿目录（不在仓库内，未提交）：`inventory.py`、`pck.py`、`gdsplit.py`、`scan.py`、`extra.py`，结果 `scan.json`、`extra.json`、`names.json`。

## 0. 摘要

- 这个游戏没有任何权限或沙箱。模组脚本与游戏本体同权限运行，游戏自带的 Godot Mod Loader 不声明、不校验、不限制任何能力。
- 绝大多数命中是样板代码（`load()`、`File.new()`、加载器 API、`set_script`）。398 个有命中的条目里，340 个只有样板命中。
- 真正的高信号项集中在少数条目：执行外部程序、加载原生代码、生成或挂载 PCK、运行时改写游戏脚本或存档脚本。9 个条目属于这一类（第 4 节）。
- 网络代码出现在 9 个条目里（HTTP 5 个，原始 UDP/TCP/WebSocket 4 个）。
- 样本里没有 `.gdc` 字节码，也没有 Godot 4 格式的包。

## 1. 样本概况

| 项目 | 数量 |
| --- | --- |
| 条目 | 500（498 个 zip，2 个 pck） |
| 含 `mods-unpacked/` 目录的 zip | 497（另 1 个 zip 把模组放在根目录 `PapiLeem-Arenas/`，见 5.2） |
| 模组文件夹（`mods-unpacked/<作者>-<名称>/`） | 507，其中 5 个条目含多个模组 |
| `.gd` 文件 | 8,539（zip 内 8,530，2 个 pck 内 9） |
| `.gdc` 字节码 | 0 |
| `.tscn` / `.tres` | 3,550 / 38,646 |
| `manifest.json` | 521 个文件；44 个不是合法 JSON（尾随逗号、控制字符），其余解析成功 |
| 原生库（`.dll` / `.so` / `.dylib`） | 1 个条目，3 个二进制（`.gdnlib`、`.gdns` 各 1 个） |
| 嵌套压缩包（`.rar` / `.zip`） | 2 个条目 |
| 未压缩总量 | 约 2.91 GB |
| 游戏安装 | `Brotato.pck`（格式版本 1，头部引擎版本 3.7.0），Steam buildid 27087826 |

zip 内的条目都没有绝对路径或 `..`（已校验，0 个违规）。

## 2. 游戏自身的加载与权限事实

依据是游戏安装目录里的 `Brotato.pck`（只读解析，未解压到磁盘）。

- **引擎层面没有沙箱。** Godot 3 的 GDScript 可以直接调用 `OS.execute`、`File`、`HTTPRequest`、`GDNative`、`ProjectSettings.load_resource_pack`。
- **游戏内置了 Godot Mod Loader（v6.x 系列）。** `res://addons/mod_loader/` 下有 60 个条目，其中 `mod_loader.gdc` 字符串里有 “Loaded %s mod files into the virtual filesystem”（挂载 zip 到虚拟文件系统）、“Overwrite script detected”（覆盖脚本）、“override.cfg setup detected” 等字样。
- **清单字段没有权限概念。** 加载器的 `ModManifest` 字段是：`name`、`namespace`、`version_number`、`website_url`、`description`、`dependencies`、`optional_dependencies`、`incompatibilities`、`load_before`、`extra`（其中 `extra.godot` 下有 `authors`、`compatible_game_version`、`compatible_mod_loader_version`、`tags`、`config_schema` 等）、`image`、`description_rich`。没有任何 `permissions`、`capabilities`、`sandbox`、`checksum`、`signature` 类字段。对 `addons/mod_loader` 的关键字统计：`permission`、`sandbox`、`trust`、`checksum`、`hash`、`signature` 均为 0 个文件命中。
- **配置档（`options/profiles/*.tres`）。** `steam` 档：`enable_mods = true`，`steam_workshop_enabled = true`，`allow_modloader_autoloads_anywhere = true`，`locked_mods = []`，`disabled_mods = []`。`default` 档：`steam_workshop_enabled = false`，但 `allow_modloader_autoloads_anywhere = true`。配置里没有任何能力拒绝项。
- **游戏存档文件名。** `res://singletons/progress_data_loader_v1.gdc` 的字符串里有 `save.json`、`save_latest.json`、`save_stable.json`；`bug_reporter_input.gdc` 里有 `progress_data.json`。这些名字在游戏代码的字符串里出现，是否都位于 `user://` 下未逐一确认。游戏自身的 `user://` 字面量：`logs/modloader.log`、`mod_user_profiles.json`、`mod_loader_cache.json`、`configs`、`perf_log.csv`。
- **结论。** 游戏对模组的能力没有门控。扫描器的报告是这些能力唯一的审查依据。

## 3. 能力计数（按条目去重）

“条目”一列是命中该能力的不同条目数；“行”是匹配的代码行数，不是调用点的去重数量。

| 能力 | 条目 | 行 | 说明 |
| --- | --- | --- | --- |
| `OS.execute` | 3 | 5 | 3025396725（3 次，含 PowerShell 与自身启动游戏）、3729073815、3833162058 |
| `OS.shell_open` | 12 | 16 | 多数打开网页或文件夹；3729073815 打开 `steam://` 并结束进程 |
| `OS.set_*` | 7 | 12 | `set_max_controller_count` 4 条目、`set_clipboard` 2 条目、`set_ime_active`/`set_ime_position`/`set_window_title`/`set_restart_on_exit` 只在 3833162058 |
| `OS.get_environment` | 7 | 7 | 3689469294、3751601322、3758164899、3759704841、3805528237、3822907056、3833162058 |
| `OS.get_executable_path` | 3 | 6 | 3738930587、3801506198、3822907056 |
| `OS.get_user_data_dir` | 2 | — | 3758164899（用于原生库缓存，`ds5_vibration_manager.gd:1400`）、3759704841 |
| `File` / `Directory` 对象 | 128 | 688 | 噪声最大的文件类规则；多数是读写配置 |
| 字面量 `user://` 路径的读写 | 16 | 36 | 见第 4 节和下面的存档说明 |
| 字面量绝对路径（`/`、`C:`、`~`、`%VAR%`） | 0 | 0 | 2 行的 `".."` 是目录名比较，不是路径穿越 |
| 写入游戏安装目录 | 1 | 2 | 3025396725 的 `dir.copy` 与 PCK 工具调用，路径由加载器 API 计算得出 |
| `HTTPRequest` / `HTTPClient` | 5 | 10 | 3025396725、3738431747、3751601322、3768330140、3817655214 |
| 原始套接字（UDP、TCP、WebSocket、ENet） | 4 | 13 | 3145676266、3384736668、3741034628、3833162058 |
| 网络合计（去重） | 9 | — | 上面两行的并集 |
| `load_resource_pack` | 2 | 3 | 2939802601（包内不存在该文件）、3833162058（`user://` 下生成的 PCK） |
| `PCKPacker`（生成 PCK） | 1 | 3 | 3833162058 |
| `GDScript.new()` 或 `source_code =` 运行时编译（行数含同文件中的 `reload()`） | 3 | 11 | 3664772498（4 行）、3738930587（3 行）、3826910671（4 行） |
| 仅 `.reload()` | 4 | 7 | 2946304846、3459013626、3759704841（4 行）、3830737914（重载子脚本，不是编译文本） |
| `Expression.new()` | 1 | 2 | 3817655214 |
| `ClassDB` | 6 | 13 | 2937057646（`ClassDB.instance("Steam")`）、3839693385（类名有白名单）等 |
| `Steam` 单例调用 | 1 | 137 | 2985539742（大厅、P2P 包收发）；没有工坊写入调用 |
| `set_script` | 51 | 294 | 噪声，节点挂脚本 |
| `call` / `callv` 使用计算出的方法名 | 19 | 50 | 噪声，反射调用游戏对象 |
| `load()` 非字面量或非 `res://` 路径 | 205 | 2,335 | 噪声，大多是按变量加载资源 |
| `Thread` / `Mutex` / `Semaphore` | 4 | 9 | 3412541843、3751601322、3825443529、3833162058 |
| 键鼠状态轮询 | 20 | 98 | 不在能力清单内，只作参考 |
| 原生库（`GD-NATIVE-002/003/004` 合计） | 1 | 8 | 3758164899（`.gdnlib`/`.gdns`/三个二进制） |
| 嵌套压缩包 | 2 | 3 | 2931164804（两个 `.rar`）、3841874064（一个 `.zip`） |
| 包内脚本（`.py`/`.ps1`） | 4 | 4 | 3137629885、3552940276、3689469294、3831517009 |
| 包内 `.git` 目录 | 5 | — | 没有非 `.sample` 的 hook |
| `override.cfg` | 0 | — | — |
| `project.godot` 中的 `[autoload]` | 0 | — | — |
| 覆盖游戏同路径文件（非 `extensions/`，含 `.gd`→`.gdc` 映射） | 6 | — | 见第 4 节 |
| 其他模组的加载器 API（含 `get_unpacked_dir`、`install_script_extension`、日志） | 333 | 825 | 噪声；多数只是读取自身目录，见 5.1 |
| 字面量中出现其他模组文件夹名 | 217 | — | 子串匹配，包含依赖关系引用，未逐条核实 |

## 4. 高信号项的证据

按能力分组，只列证据最直接的条目。行号指 zip 内的文件路径。

### 4.1 执行外部程序、原生代码、生成或挂载 PCK、改写游戏代码（9 个条目）

- **3025396725 KANA-ModLoaderPatcher 1.1.1**。它的代码能做以下事情：
  - 通过 `HTTPRequest` 从 GitHub 下载 Godot Mod Loader 的发布包、`godotpcktool.exe` v1.9（`panel_patch_modloader.gd:12-14`，`:143`）。源码里没有校验哈希的代码（`sha`、`hash`、`checksum` 均无命中）。
  - 用 `OS.execute("powershell.exe", ["-Command", "Expand-Archive ..."])` 解压（`:80`、`:84`）。
  - 备份 `Brotato.pck`（`:128` 的 `dir.copy`），再用下载的工具 `OS.execute(PCK_TOOL, ["--pack", BROTATO_PCK, "--action", "add", ...])` 原地改写（`:108`）。
  - 用 `OS.execute(BROTATO_EXE, [], false)` 启动游戏（`:120`）。
  - 这些是代码能做的事。源码的注释和描述说明它是为了给加载器打补丁，但这一点无法从静态代码验证，也没有运行。
- **3758164899 wangerry-DualSensePlus 1.2.20**。包内有原生库 `libds5_native.dll` / `.so` / `.dylib`，以及 `ds5_native.gdnlib`、`ds5_native.gdns`（`ds5_native.gdnlib:4-6`）。`scripts/ds5_vibration_manager.gd:1400-1437` 的流程是：把包内库复制到 `user://ds5_tmp/`（`OS.get_user_data_dir()`），写出指向该副本的 `.gdnlib`，然后加载。注释说明每次启动都会刷新副本。原生库的导入表见第 8 节。
- **3833162058 BrotatoOnline-Multiplayer 0.9.17**。
  - `mod_clock.gd:300-324` 的 `_write_pack` 用 `PCKPacker.new()` 生成一个 PCK（`:304-305`），目标是 `user://brotato_online_mod_clock.pck`（`:19`），然后用 `ProjectSettings.load_resource_pack(...)` 挂载（`:176`、`:324`）。
  - 同一文件里有文本替换逻辑，改写的是游戏脚本的源码（替换 `OS.get_ticks_msec()`、`randomize()` 等，`:281-297`）。这是在运行时改写游戏代码，不是在包内附带的代码。
  - `error_report.gd:154-157` 用 `OS.execute(wevtutil.exe, ["qe", "Application", ...])` 读取 Windows 应用程序事件日志（事件 1000、1002）。
  - `session.gd:1204` 调用 `OS.set_restart_on_exit(true, args)`（退出时以参数重启自身）。
  - `chat.gd:467` 等处调用 `OS.set_ime_active`；`session.gd:802` 调用 `OS.set_window_title`。
  - `net_udp.gd:6`、`:26-27` 用 `PacketPeerUDP` 直连收发：一个 UDP 端口收发所有玩家的包，局域网或端口转发的公网都能用（代码注释如此说明）。
- **3320396913 Starkandco-ItemControls 1.0.0**（替换游戏存档脚本）。它的包内有 `singletons/progress_data.gd`，共 223 行。这个文件 `extends "res://singletons/progress_data.gd"`，但在模组目录里定义了 `save()` 与 `load_game_file()`，直接读写游戏的存档文件（`SAVE_PATH` 继承自游戏脚本，模组自己没有定义这个路径；第 `:9-16`、`:91-98`、`:204` 行），还用 `dir.copy(SAVE_PATH, SAVE_LATEST_PATH)` 复制备份（`:53`）。这样它就替换了游戏的存档逻辑。同包还替换了 `singletons/item_service.gd` 与 `ui/menus/run/difficulty_selection/difficulty_selection.gd`。另一个版本 3324384714 同样替换了 `progress_data.gd`（内容只有 7 行，只是 `extends`），并写自己的 `user://save_data.json`（`difficulty_selection.gd:317`、`:323`）。
- **3729073815 Cedri-ModManager 0.5.4**。`mod_manager_tab.gd:839-843`：Windows 下 `OS.execute("cmd.exe", ["/C", "timeout /t 2 /nobreak >nul & start steam://rungameid/1942280"])`，其他系统下 `OS.shell_open("steam://...")`，然后 `get_tree().quit()`。
- **3738930587 The-BossRush 1.4.15**。`scripts/broeditor_compat.gd:22-23` 用 `GDScript.new()` 并给 `source_code` 赋值（来自对脚本源码的字符串替换）。它还调用 `OS.get_executable_path()`。源码文本的来源需要进一步确认。
- **3664772498 Dbear-Capybara 2.1.1**。`extensions/shop/improved_tooltips_popup_compat.gd:39-40` 对脚本赋 `source_code` 后调用 `reload()`。
- **3826910671 Hongh-TwoKeyboards 1.0.2**。`mod_main.gd:68-69` 对脚本赋 `source_code = source` 后调用 `reload()`。源码的来源需要进一步确认。
- **2939802601 SCGM-AuxiliaryExpansion 0.0.5**（上面 9 个中的最后一个，依据较弱）。`mod_main.gd:8` 调用 `ProjectSettings.load_resource_pack(dir + "godot-lua-pluginscript.zip")`，但这个文件不在本条目的任何位置。这是一个悬空依赖，它在别处是否存在没有验证。

### 4.2 网络（9 个条目）

| 条目 | 方式 | 字面量地址 / 说明 |
| --- | --- | --- |
| 3738431747 byptah-EndlessLeaderboard 0.8.7 | `HTTPRequest` POST JSON | `config.gd:10` `https://api-brotato.byptah.com`；`lib/run_tracker.gd:201` 发送 JSON 请求体 |
| 3751601322 RunTracker-BrotatoRunTracker 1.3.0 | `HTTPRequest` | `run_tracker.gd:14` `https://brotatotracker.com/api/runs`；另有线程和文件写入 |
| 3817655214 Mojimoon-BroEditor 3.2.1 | `HTTPRequest` 与 `Expression.new()` | `ui/cloud.gd:12` 第三方域名 `broeditor-*.mojimoon.top`，`:132-136` 发送请求；`graph/formula.gd:91` 与 `ui/editor_ui.gd:4932` 用 `Expression` |
| 3768330140 FengLiu-FengAddMods 2.7.6 | `HTTPRequest` | `net/potato_world_session.gd:44-45` 的加入与轮询请求；同时替换了 `melee_weapon.gd`、`ranged_weapon.gd` |
| 3025396725 KANA-ModLoaderPatcher 1.1.1 | `HTTPRequest` | 下载 GitHub 发布包（见 4.1） |
| 3384736668 RampagingHippy-Archipelago 0.18.1 | WebSocket | `ap/ap_websocket_connection.gd:66` `wss://%s`（服务器由用户填写）；`ap_ui_options.gd:21-26` 使用 `OS.shell_open` |
| 3145676266 QianMo-BroLab 1.2.0 | UDP | `share/share_net_udp.gd:5` `PacketPeerUDP` |
| 3741034628 six666-BrotatoOnline 6.6.6 | UDP | `scripts/lan_discovery.gd:36-51` 广播与监听 |
| 3833162058 BrotatoOnline-Multiplayer 0.9.17 | UDP | `net_udp.gd:6` 直连收发所有玩家的包（见 4.1） |

另外，`steamcommunity.com`（6 行）、`github.com`（3 行）、`discord.gg`（2 行）等字面 URL 出现在打开网页的代码里，不是数据通道。

Steam 网络：2985539742 Pasha-Brotatogether 1.7.0 有 137 次 `Steam.*` 调用，包括 `createLobby`、`joinLobby`、`setLobbyData`、`sendP2PPacket`、`readP2PPacket`、`acceptP2PSessionWithUser`（`bt_harness.gd:286`、`:515` 等）。扫描中没有发现工坊写入类调用（`createItem`、`submitItemUpdate`、`setItemMetadata` 等）。

### 4.3 对游戏存档与其他模组的读写

- 字面量 `user://` 读写的 16 个条目里，`user://` 多为模组自己的配置文件（`user://mod_config/...`、`user://configs/...`、`user://brotato_online_settings.cfg` 等）。
- 没有任何条目在字符串里出现游戏存档名 `save.json`、`save_latest.json`、`save_stable.json`。
- 替换游戏同路径文件（不经过 `extensions/`）的 6 个条目：2951693322 JuneFurrs-Assassin（`overlap/hitbox.tscn`、`entities/units/enemies/enemy.gd`、`overlap/hitbox.gd`）；3320396913 与 3324384714 Starkandco-ItemControls（见 4.1）；2937057646 otDan-BetterModList（`ui/menus/pages/mods/menu_mods.gd` 与 `.tscn`）；3768330140 FengLiu-FengAddMods（见 4.2）；3381952193 ProdigalTechie-Modato（`singletons/item_service.gd`）。
- 读取其他模组目录：`ModLoaderMod.get_unpacked_dir() + "<其他模组>/"` 的写法在 217 个条目的字面量中出现了对 59 个其他模组文件夹名的引用，常见的例子是 Darkly77-ContentLoader（84 份清单把它列为依赖）。这属于依赖调用，而不是越权读取。

### 4.4 原生库、嵌套包与其他

- 原生库 3758164899：见 4.1 与第 8 节。
- 嵌套压缩包：2931164804 yuwuhuaxiang-Jujuwuyu 1.1.1 含两个 `.rar`（中文文件名，位于 `content/`）；3841874064 Lasonbrah-VLMRemake 1.7.0 含一个 `.zip`（`content/UI/title_screen_1/title_imgs/VLM_title_Logo.zip`）。它们没有被扫描器展开。
- 剪贴板写入：3412541843 Sygnano-SavingSystem 1.1.1 与 3841874064 的 `OS.set_clipboard`。
- 外部程序读取：3822907056 xiaomaobiejiao-ModManager 1.0.0 同时有 `OS.get_environment`、`OS.get_executable_path` 与 `OS.shell_open`。

## 5. 误报来源（噪声）

### 5.1 样板代码（占命中的大头）

- 398 个有规则命中的条目里，340 个只有以下样板命中：`load()`（205 个）、`File.new()`（128 个）、加载器 API（333 个）、`set_script`（51 个）、`call` 计算方法名（19 个）、键鼠轮询（20 个）。这些是 Godot 模组的常规写法，单独出现不说明风险。
- 加载器 API 的分布：`install_script_extension`（358 个条目）、`ModLoaderLog.info`（312 个）、`add_translation`（158 个）、`get_unpacked_dir`（304 个）。`get_unpacked_dir` 基本都是读取自身目录。
- `OS.get_ticks_msec`（46 个条目）与 `OS.get_name`（17 个）是计时和平台判断，已从能力计数中排除。

### 5.2 共享文件（同一份文件出现在多个条目里）

- 按 SHA-256 统计，34 组 `.gd` 文件在 3 个以上条目里出现相同字节，共覆盖 32 个条目。最大的一组是同一个兼容层模板的 `compatible/base/loader_base.gd`，出现在 9 个条目里；另有 `DigThat-InfiniteBank/loader/base.gd`（5 个）、`Lasonbrah-Elemento` 的 `Summoner_stats.gd`（5 个）、`Darkly77-ContentLoader/content_data.gd`（4 个）等。
- 没有任何条目包含 Godot Mod Loader 本身的副本（`class_name ModLoader*` 定义为 0 个条目）。
- 有 1 个根目录模组：3689469294 PapiLeem-Arenas 2.2.4 的 zip 以 `PapiLeem-Arenas/` 开头，没有 `mods-unpacked/`。按照加载器的挂载约定，它可能不会被加载，但这一点没有运行验证。该条目还含 `tests/run_regression.ps1`。

### 5.3 依赖库（不是复制，但会被多处引用）

- `Darkly77-ContentLoader`（84 份清单声明依赖）、`Darkly77-Brotils`（53）、`dami-ModOptions`（9）。依赖声明在 `manifest.json` 的 `dependencies` 中，它们不是复制进每个条目的代码。

### 5.4 清单与版本

- 清单中 `extra.godot.compatible_mod_loader_version` 声明的版本：`6.x` 约 300 份，`3.0.0` 80 份，`4.0.0` 32 份。旧版加载器的模组能否在 6.x 中运行，未验证。
- 清单里有少量非标准字段（`version`、`note`、`source`、`weapons`、`textures`、`texts`），加载器是否忽略，未验证。

## 6. 最先看的 10 个条目

排序依据：是否能在游戏安装之外执行或改写（外部程序、游戏 PCK、游戏存档），然后是原生代码，然后是运行时编译游戏脚本，最后是把数据发往第三方服务器。这是分诊顺序，不是风险等级。

1. **3025396725 KANA-ModLoaderPatcher 1.1.1**：从 GitHub 下载工具并执行，无哈希校验；改写 `Brotato.pck` 并启动游戏（4.1）。
2. **3758164899 wangerry-DualSensePlus 1.2.20**：包内原生库，运行时复制到 `user://ds5_tmp/` 后加载（4.1、第 8 节）。
3. **3833162058 BrotatoOnline-Multiplayer 0.9.17**：生成 PCK 并挂载，改写游戏脚本源码，读取 Windows 事件日志，UDP 直连（4.1）。
4. **3320396913 Starkandco-ItemControls 1.0.0**：替换游戏存档脚本，读写游戏的存档文件（4.1）。
5. **3729073815 Cedri-ModManager 0.5.4**：`cmd.exe` 与 `steam://` 启动游戏并退出（4.1）。
6. **3738930587 The-BossRush 1.4.15**：`GDScript.new()` 加上源码字符串替换（4.1）。
7. **3738431747 byptah-EndlessLeaderboard 0.8.7**：`HTTPRequest` POST 到第三方域名，请求体为 JSON（4.2）。
8. **3751601322 RunTracker-BrotatoRunTracker 1.3.0**：`HTTPRequest` 到第三方域名，另有线程与文件写入（4.2）。
9. **3817655214 Mojimoon-BroEditor 3.2.1**：`Expression` 解析、`HTTPRequest` 到第三方域名、文件读写（4.2）。
10. **2985539742 Pasha-Brotatogether 1.7.0**：137 次 Steam 调用，大厅与 P2P 数据收发（4.2）。

紧随其后：2939802601 SCGM-AuxiliaryExpansion（悬空的 `load_resource_pack`）、3664772498 Dbear-Capybara 与 3826910671 Hongh-TwoKeyboards（运行时源码赋值）、3384736668 RampagingHippy-Archipelago（WebSocket 加 `shell_open`）、3768330140 FengLiu-FengAddMods（替换两个游戏脚本并走 HTTP）。

## 7. 可行性判断与规则草案

### 7.1 判断

**值得做，但只做 MVP。** 理由：

- 游戏没有任何门控。扫描器的报告是唯一的审查依据，而高信号项集中在约 10 个条目里，这个收益是真实的。3025396725 与 3833162058 的代码能够改写游戏本体或存档，这类能力用现有的 .NET 规则包无法覆盖。
- 但大多数信号是样板。规则必须按路径分类（`user://` 与游戏目录、`res://` 只读）和按链路分级（下载后执行、生成 PCK 后挂载、复制原生库后加载），单看 API 名称会产生大量误报。
- 扫描器不应该复刻 .NET 版的全部深度。`.gdc` 字节码在样本里是 0 个，Godot 4 格式也没有出现，都可以先不做。
- 所有 `.gd` 分析都是行级的、字符串感知的匹配，不是完整解析器。它会漏掉计算出的 API 名称，报告必须写明覆盖范围为 `partial`。

### 7.2 规则草案

沿用现有规则包的风格：规则族、类别、报告内容、分级（`notice`、`warning`、`critical`）。游戏没有 `gameVerdict`，所以不设定逐游戏的裁决。

| 规则 | 类别 | 报告 | 分级建议 |
| --- | --- | --- | --- |
| `GD-PROCESS-001` | `process` | `OS.execute` | `warning`；程序路径来自 `user://` 或由下载写入时 `critical` |
| `GD-PROCESS-002` | `process` | `OS.shell_open` | 字面 `http(s)://`、`steam://` 为 `notice`；计算值为 `warning` |
| `GD-PROCESS-003` | `process` | `OS.kill`、`OS.create_process`、`OS.set_restart_on_exit` | `notice` |
| `GD-FILE-001` | `files` | `File`/`Directory` 的写入、删除、复制、建目录 | 指向 `user://` 外或计算路径时 `warning` |
| `GD-FILE-002` | `files` | 写入游戏安装目录（`Brotato.pck`、`Brotato.exe`，或由 `globalize_path` 得到的安装目录） | `critical` |
| `GD-FILE-003` | `files` | 读写游戏存档名（`save.json`、`save_latest.json`、`save_stable.json`、`progress_data.json`） | `warning` |
| `GD-OVERRIDE-001` | `overwrite` | 同路径覆盖游戏文件（非 `extensions/`） | `notice`；覆盖 `.gd`（游戏为 `.gdc`）或存档、核心脚本时 `warning` |
| `GD-NET-001` | `network` | `HTTPRequest`、`HTTPClient` | 字面域名 `notice`；计算地址 `warning` |
| `GD-NET-002` | `network` | `StreamPeerTCP`、`PacketPeerUDP`、`WebSocket*`、`ENet*`、`TCP_Server`、`UDPServer` | `notice`；监听 `warning` |
| `GD-DYNLOAD-001` | `dynamic-code` | `ProjectSettings.load_resource_pack` | `res://` 来源 `notice`；`user://` 或运行时生成来源 `warning` |
| `GD-DYNLOAD-002` | `dynamic-code` | `PCKPacker` 生成 PCK | 与挂载同现时 `critical` |
| `GD-DYNLOAD-003` | `dynamic-code` | `GDScript.new()`、`source_code =`、`reload()` 用于文本编译 | `warning`；源码来自网络或 `user://` 时 `critical` |
| `GD-DYNLOAD-004` | `dynamic-code` | `Expression.new()` | `notice` |
| `GD-DYNLOAD-005` | `dynamic-code` | `ClassDB.instance` 与 `class_exists`，类名为计算值 | `warning`；白名单守卫无法静态确认，按 `warning` 报告 |
| `GD-DYNLOAD-006` | `dynamic-code` | `call` / `callv` 使用计算出的方法名 | `notice` |
| `GD-NATIVE-001` | `native` | `GDNative`、`NativeScript`、`.gdnlib`、`.gdns` 引用 | `warning` |
| `GD-NATIVE-002` | `native` | 包内原生库（PE、ELF、Mach-O 魔数）；按导入表分级 | `notice`；导入 `CreateProcess`、`WinExec`、`socket`、`connect`、`VirtualProtect`、`LoadLibrary` 等时 `warning` |
| `GD-NATIVE-003` | `native` | 原生库从包内复制到 `user://` 后再加载 | `critical` |
| `GD-PAYLOAD-001` | `payload` | 包内嵌套压缩包（zip、rar、7z） | `notice`；嵌套 `.pck` 时 `warning` |
| `GD-PAYLOAD-002` | `payload` | 包内脚本（`.py`、`.ps1`、`.sh`、`.bat`） | `notice` |
| `GD-PAYLOAD-003` | `payload` | 包内 `.git/hooks` 有非 `.sample` 的 hook | `warning` |
| `GD-MODS-001` | `other-mods` | 经加载器 API 或字面路径读取其他模组目录 | `notice`；写入其他模组目录时 `warning` |
| `GD-STEAM-001` | `steam` | `Steam` 单例（只读与大厅 P2P）；`ClassDB("Steam")` | 只读和大厅 `notice`；工坊写入（`createItem`、`submitItemUpdate`、`setItemMetadata` 等）`critical` |
| `GD-CFG-001` | `config` | `override.cfg`、`project.godot` 中的 `[autoload]` | `warning` |
| `GD-LAYOUT-001` | `layout` | zip 根下没有 `mods-unpacked/` | `warning`（“加载器可能不挂载”，需要运行验证） |
| `GD-OBFUSC-001` | `obfuscation` | `.gdc` 字节码（无法静态读取） | `notice`；`.gd` 解析失败时 `warning` |
| `GD-RECON-001` | `recon` | `OS.get_environment`、`OS.get_executable_path`、`OS.get_cmdline_args`，读取 Windows 事件日志（`wevtutil`） | `notice` |
| `GD-THREAD-001` | `threads` | `Thread`、`Mutex`、`Semaphore` | `notice` |
| `GD-INPUT-001` | `input-capture` | 键鼠状态轮询 | `notice` |

约 28 条规则。与现有 75 条的 `SD-*` 规则并列，ID 前缀用 `GD-`。

### 7.3 体量估计（粗估，未实施）

- 现有 `src/` 下 C# 共 5,685 行，作为参照。
- 新增约 2,300–2,900 行 C#：zip 读取与路径校验（约 150）、PCK v1 解析并递归（约 200）、GDScript 3 的注释与字符串感知分词（约 300）、规则匹配与路径分类（约 500–700）、链路状态（下载后执行、生成后挂载、复制后加载，约 200）、清单与布局检查（约 200）、原生导入表（PE 与 ELF，约 400–600）、报告集成（约 200）。
- 规则包 JSON 约 500 行；测试约 600–800 行。测试样本必须是人工合成的，不能把工坊里的模组内容放进仓库。
- 粗估单人 3–4 周。

### 7.4 allowlist（SHA-256 白名单）是否适用

- **当前样本中，白名单是空的。** 它按“来源可核实的官方构建”放行，而本样本里：
  - 唯一的原生二进制 3758164899 是第三方构建，没有官方来源，不能放行。
  - 34 组共享的 `.gd` 文件来自不同作者的模组，不是官方发布物，不能放行。
  - Godot Mod Loader 与 `godotpcktool.exe` 不在任何条目里。它们只会在 3025396725 运行时从 GitHub 下载。它们的官方哈希可以在将来加入白名单，但需要从 GitHub 发布页取得（本次未联网），而且扫描器的输入是条目文件，不会扫描运行时下载的内容。
- 如果以后有条目打包了 Godot Mod Loader 的官方文件，那么按“官方发布版本的 SHA-256”放行会有意义。在此之前，白名单对本游戏没有实际作用。
- 文本文件（`.gd`）的共享关系不适合 SHA-256 白名单，它们需要“上游仓库与标签”作为来源，现有设计没有这个字段。

## 8. 未验证与偏差

- **偏差。** 我对 3758164899 包内的一个 `.dll` 做了一次只读的导入表查看（`objdump -p`），另外对 `.so` 做了 `readelf`。这两个文件先被写到会话草稿目录的新空目录里，没有执行。用户要求“不要扫描 `.dll` 文件”，本次我没有运行现有扫描器，也没有对任何其他游戏的 `.dll` 做处理。这一步属于阅读导入表，但它仍然是对 `.dll` 的读取，需要你知道。
- 原生库的导入表结论：
  - PE（`libds5_native.dll`，约 80 个导入名，列表里混有少量解析噪声）包括 `CreateFileW`、`ReadFile`、`WriteFile`、`DeviceIoControl`、`CM_Get_Device_Interface_PropertyW`、`DirectInput8Create`、`LoadLibraryW`、`GetProcAddress`、`VirtualProtect`、`CreateThread`、`waveOutOpen`/`waveOutWrite` 等。没有网络和进程创建的导入。
  - ELF（`libds5_native.so`，NEEDED：`libasound`、`libudev`、`libc`）：`open`、`read`、`write`、`ioctl`、`poll`、ALSA、udev 符号。没有 `socket`、`exec`、`dlopen` 符号。
  - Mach-O（`libds5_native.dylib`）：`objdump` 没有输出，未分析。
  - 这些只能说明导入的符号，不说明代码会不会调用它们。
- 没有运行任何模组或游戏，没有验证加载器的实际挂载行为（例如 `PapiLeem-Arenas` 的根目录布局）。
- 没有联网，所以 GitHub 下载内容、第三方服务器的接口与数据格式都没有核实。
- `.gd` 分析是行级的正则加注释与字符串处理，不是完整的 GDScript 解析器。计算出的 API 名称、别名、跨行调用会漏报。`hits` 是匹配的行数，不是去重后的调用点。
- 第 3 节的“条目”数是去重后的数字；其中 `load()`、`File`、加载器 API 等噪声类别的数字可靠，但是否危险不可靠。
- 游戏存档文件名只在游戏代码的字符串里确认过，它们相对于 `user://` 的完整路径未逐一验证。
- 没有检查 `.import`、`.md5`、`.stex` 等 Godot 编辑器缓存文件的内容（它们是资源，不是代码）。
- `Brotato.pck` 的引擎版本只读取了头部数字（3.7.0），没有与游戏可执行文件的版本字符串交叉核对。
- 本次没有提交、推送，也没有修改仓库中已有的文件。仓库里其他 worker 的未提交修改（`docs/rules.md` 等）保持原样。

## 9. 复现

脚本与结果在会话草稿目录，不在仓库内：

- `inventory.py`：zip 条目清单（按扩展名统计、路径校验）。
- `pck.py`：Godot 3 PCK 文件表解析（只读）。
- `gdsplit.py`：GDScript 的逐行 code/full 双视图（注释与字符串感知）。
- `scan.py`：规则扫描，输出 `scan.json`。
- `extra.py`：第二轮扫描（`PCKPacker`、`GDScript` 编译、加载资源包、网络、跨模组字面量），输出 `extra.json`。
- `names.json`：条目号到模组名与版本号的映射。

规则的文件路径见 zip 内的相对路径，例如 `mods-unpacked/KANA-ModLoaderPatcher/ui/menus/pages/mods/parts/panel_patch_modloader.gd`。
