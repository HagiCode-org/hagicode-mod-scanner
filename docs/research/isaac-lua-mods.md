# Isaac（Steam appId 250900）创意工坊 Lua 模组：静态能力调研

- 日期：2026-12-02
- 范围：`~/.local/share/Steam/steamapps/workshop/content/250900/` 下的 507 个条目（均在近 7 天下载）。
- 方法：只读。没有运行任何模组，没有解压任何压缩包，没有扫描 `.dll`。对 `.lua` 做注释剥离和字符串分离后用规则计数（脚本与输出见文末）。
- 与其他工作的边界：`.dll` 由 Slay the Spire / Noita 的同事用现有扫描器处理，这里不碰。本项目的三个 `res/inject.bin` 是 Windows PE（文件头 `MZ`），只记录了大小、文件头和哈希，内容未分析，见第 8 节。
- 本研究只描述"代码可以做什么"，不判定任何模组为恶意。

## 结论先行

1. **332 / 507 个条目含 Lua**，共 11,459 个 `.lua` 文件、约 231.8 MB。现有 IL 扫描器对这 332 项（约 65%）完全看不到。
2. **Lua 层的对外能力很少。** `io.open` 仅 2 项（5 处）；`os.execute`、`io.popen` 为 0；网络 API 为 0（没有任何模组 `require` socket/http）；原生库加载为 0（`package.loadlib` 与 `.so/.dll` 字符串均为 0）。
3. **真正值得看的是三类信号**：
   - 控制台输入当代码执行：4 项。
   - 读取兄弟模组目录、宿主日志或游戏路径：6 项用 `../mods/` 读取兄弟模组的字体/精灵资源，1 项读取 Documents 下的游戏日志。
   - **包内的原生可执行文件：9 项**（3 个 PE 文件 `inject.bin`，8 个 zip 内共 13 个 exe/dll 成员）。这一类比 Lua 调用更值得关注。
4. **建议**：值得做一个**窄的 Lua 规则族**（约 1–2 周的 MVP），外加"包内非 Lua 载荷清单"，并把 PE 部分转交 PE 扫描器。不值得为 Lua 单独做 SHA-256 白名单：没有可溯源的条目，见第 7.4 节。

## 2. 游戏 Lua 环境（本机游戏文件与二进制得到的事实）

游戏目录：`~/.local/share/Steam/steamapps/common/The Binding of Isaac Rebirth/`（本机只安装了 Rebirth 本体，没有 Afterbirth+ / Repentance 的独立目录；工坊里的 Afterbirth+ 与 Repentance 模组运行在这套二进制上，API 差异未逐项核对）。

| 事实 | 依据 | 状态 |
| --- | --- | --- |
| Lua 版本为 5.3 | `isaac.x64` 字符串 `Lua 5.3` | 已验证（二进制字符串） |
| 标准库已链接：base、coroutine、debug、io、math、os、package、string、table、utf | `luaopen_*` 符号字符串 | 已验证（链接） |
| 对某个 Lua 环境置空 `arg`、`dofile`、`loadfile` | 二进制中 `arg=nil`、`dofile=nil`、`loadfile=nil`，紧邻 `resources/scripts/linux64/?.so` 与 "There was an error running the lua file" | 字符串级证据；**作用域和作用时机未验证**（不清楚是否所有模组都受影响） |
| `io`、`os`、`debug` 在模组中是否可用 | 未运行验证 | **未验证**。但本机日志里有 `module 'debug' not found`（见下） |
| 模块搜索路径 | 本机 `log.txt`：`no file 'resources/scripts/debug.lua'` 与 `no file '<模组目录>/debug.lua'` | 已验证（日志）。日志里没有 C 搜索器的行，说明搜索器可能被替换，未验证 |
| 游戏自带 Lua 文件 | `resources/scripts/`：`enums.lua`、`json.lua`、`main.lua`、`mobdebug.lua`、`socket.lua` | 已验证（文件列表） |
| `require "json"` 解析到游戏自带的 `json.lua` | 搜索路径含 `resources/scripts/?.lua`；169 个模组 `require "json"`，其中只有 5 项自带 `json.lua` | 由路径与计数推出，未运行验证 |
| 原生模块 | `resources/scripts/socket.lua` 要求 `socket.core`；cpath 对应 `resources/scripts/linux64/socket/core.so`（本机存在），另有 `resources/scripts/socket/core.so`、`core.dll` 副本 | 已验证（文件存在）；模组中无 `require socket` |
| 模组可用的 Isaac API 名称 | 二进制字符串：`RegisterMod`、`ExecuteCommand`、`SaveModData`、`LoadModData`、`HasModData`、`RemoveModData`、`DebugString`、`ConsoleOutput` 等；没有 Http/Socket/Download/Fetch/Curl 类名字 | 已验证（字符串）。注意：Repentance 才有的 API 不在本二进制里 |
| 模组数据路径 | `savedatapath.txt`：`Modding Data Path: .../binding of isaac afterbirth+ mods/` | 已验证（文件）；`g_ModdingDataPath` 字符串存在 |
| `metadata.xml` 结构 | 507 项全部只有 `name`、`directory`、`id`、`description`、`version`、`visibility` 和 `<tag id>` | 已验证。**没有权限、能力或依赖声明字段** |
| 游戏自身的权限机制 | 无权限声明；`metadata.xml` 中的 `Lua` 只是分类标签（277 项有该标签；57 项有 `.lua` 却没有该标签；2 项有标签却没有 `.lua`） | 已验证。禁用模组的方法（`disable.it` 标记）来自记忆库中的既往实测，本次未重测 |
| 游戏日志 | `~/.local/share/binding of isaac afterbirth+/log.txt`：30 次 `Running Lua Script`，有若干模组报错（`attempt to call a nil value (global 'include')`、`module 'debug' not found` 等） | 只覆盖本机最近的运行，不代表全部工坊项 |

**对安全分析的含义**：游戏没有"声明-授权"式的权限模型。所谓沙箱只是部分全局被置空，`_G` 仍在，能通过 `_G` 访问到任何仍存在的全局。因此"没有某个全局"不能当作"做不到"。

## 3. 计数

### 3.1 条目与包内容

| 项目 | 数量 | 说明 |
| --- | --- | --- |
| 工坊条目 | 507 | 全部有 `metadata.xml` |
| 含 `.lua` | 332 | 无 `.lua`：175 |
| `.lua` 文件 | 11,459 | 共 231,817,060 字节；内容不同的哈希 11,038 个 |
| Lua 字节码（`\x1bLua` 开头） | 0 | |
| 非 UTF-8 的 `.lua` | 6 个文件，分布在 4 项 | 多为编码问题，不是恶意迹象 |
| zip 压缩包 | 12 个 | 8 个含 exe/dll（共 13 个成员）；3 个含 `.lua`（共 8 个成员，**未纳入 Lua 计数**） |
| `res/inject.bin` | 3 项 | 全部是 PE（文件头 `MZ`），每个 562,688 字节，三个哈希各不相同（前缀 `93b8f722`、`1630eea8`、`977008ca`） |
| 其他脚本类文件 | py 29、bat 8、sh 3，共 18 项 | 未执行，只计数 |

### 3.2 Lua 能力计数（"项目数 / 处数"）

处数指命中的代码行数（字符串内容和注释已剔除，关键字规则只作用于代码部分）。

| 规则 | 能力 | 项目数 / 处数 | 主要项目 |
| --- | --- | --- | --- |
| LUA-FILE-001 | `io.open` / `lines` / `input` / `output` | 2 / 5 | 2487500238（读 Documents 下的游戏日志，见 §6）；3631023221（`tests/` 中 3 处） |
| LUA-FILE-002 | `os.remove` / `rename` / `tmpname` | 0 / 0 | |
| LUA-PROC-001 | `io.popen` | 0 / 0 | |
| LUA-PROC-002 | `os.execute` | 0 / 0 | 原始扫描中的 2 处只在文本里出现（"~lua os.execute("），已剔除 |
| LUA-ENV-001 | `os.getenv` | 1 / 1 | 2487500238（`SYSTEMDRIVE`、`USERNAME`，同一行内两次调用） |
| LUA-DYN-001 | `load` / `loadfile` / `dofile`（剔除模组自定义的同名函数后） | 9 / 99 | 3631023221（90 处，其中 `tests/` 89 处）；其余见 §4.3 |
| LUA-DYN-002 | `string.dump` | 0 / 0 | |
| LUA-NATIVE-001 | `package.loadlib` | 0 / 0 | |
| LUA-NATIVE-LIB | `.so` / `.dll` / `.dylib` 字符串 | 0 / 0 | |
| LUA-MODPATH-001 | `package.path` / `cpath` / `preload` / `loaded` 写入 | 4 / 150 | 3631023221（147 处，测试夹具）；1348031964、2653691445、2722017893 各 1 处 |
| LUA-REFL-001 | `debug.*` | 33 / 155 | `debug.traceback` 80、`debug.getinfo` 57；`debug.getupvalue` / `setupvalue` 仅 3631023221 的测试文件中（4 处）；其余 14 处是模组自己定义的 `debug` 表（如 `debug.Log`），也在 3631023221 |
| LUA-ENV-002 | `_G`（371）、`_ENV`（2）、`setfenv` / `getfenv`（0） | 31 / 373 | 2729252633（73）、2509768985（72）、2880387531（37） |
| LUA-NET-REQ | `require` socket / ssl / http / ltn12 / mime / smtp / ftp / url | 0 / 0 | 注：`require "tp.lua"` 在 1 项中出现（名称与 LuaSocket 的 `tp` 撞名，解析结果未核对） |
| 网络 | 本二进制没有可供模组调用的 HTTP/socket API | — | |
| LUA-NET-URL | 字符串里的 URL（只在文本中） | 9 / 11 | 多为描述文字、视频、REPENTOGON 安装页 |
| `mobdebug` | `pcall(require, "mobdebug")` 等，调用游戏自带调试器 | 13 个文件 | 没有任何模组调用 `mobdebug.listen`（监听端口，默认绑定 `*`） |
| LUA-CONSOLE-001 | `Isaac.ExecuteCommand`（按行计） | 61 / 522 | 第一参数为字面量：60 项 / 462 处；第一参数为变量或表达式：14 项 / 76 处（两类按行计，略有重叠） |
| LUA-CONSOLE-ARG（字面量命令） | `goto` 19 项（66 处）、`stage` 19（45）、`restart` 23（34）、`debug` 16（75）、`lockachievement` 6（77）、`spawn` 6（30）、`reseed` 10（16）、`reloadshaders` 15（15）、`luamod` 1（2）、`clearcache` 1（2） | | `luamod` 与 `clearcache` 在二进制字符串中存在；`lockachievement` 的名称未在二进制中核对 |
| LUA-SAVE-001 | `Isaac.SaveModData` / `LoadModData` / `HasModData` / `RemoveModData` | 56 / 167 | 只读写模组自己的数据（按 `RegisterMod` 的对象）；是否能跨模组读写未验证 |
| `Isaac.GetPersistentGameData` | 读取游戏持久进度 | 27 / 423 | 游戏 API，不是文件 |
| LUA-PATH-UP | 字符串里的 `../` | 19 / 70 | 见 §3.3 |
| LUA-PATH-ABS | 绝对路径字面量（`/Users/`） | 1 / 1 | 2487500238 |
| 路径形式的存档/日志名 | `log.txt`、`options.ini`、`savedatapath`、`save\d+.dat` 等 | 7 / 8 | 大多是文本里的提示语；只有 2487500238 真正打开了日志文件 |
| LUA-REQ（非字面量） | `require(变量)` 或 `pcall(require, 变量)`（按带词边界的修正规则计数，基于保存的行文本，近似值） | 24 / 37 | 3 个项目最多：2653691445（6）、2978501842（3）、3406153547（3） |
| `require` 字面量 | 197 项有字面量 `require`；2,681 个不同模块名 | | 最多的是 `json`（169 项，游戏自带） |
| 路径发现 | `pcall(require, "")` 解析错误信息以求得模组绝对路径 | 17 项 | 包括 V1 Character、T. Cain Rework、EID 系列等 |
| 不透明长字面量（≥256 字符，熵 > 5） | 4 项，18 处 | | 多为翻译表（如 `descriptions/ab+/ru.lua`） |
| 超过 2000 字符的代码行 | 13 项，149 行 | | 3769073098、836319872 各 43 行 |
| 字节码、长 base64（≥1024 字符）、Lua 中 `.exe`/`inject`/`CreateRemoteThread` 类字符串 | 0 | | |

### 3.3 `../` 的去向（70 处，19 项）

| 去向 | 项目数 / 处数 | 项目 |
| --- | --- | --- |
| `../mods/` 兄弟模组目录（读取资源，通过引擎的 `Font:Load` / `Sprite:Load` 与 `EID:loadFont`） | 6 / 14 | 2487500238、3408837286、3769073098、3782698829、3838585976、836319872 |
| `../../../Repentogon/...`（读取 REPENTOGON 的动画文件） | 1 / 1 | 3127536138 |
| 进入游戏或其它模组的资源（`../content/...`、`../stageapi/...`、`../blockhead_gaper/...` 等 anm2 / png / fnt） | 5 / 30 | 1536643474、1762369129、2403871374、2880387531、3012430463 |
| 其它 `../` | 3 / 16 | 3503885496、3631023221、3778123093 |
| 仅为路径运算（`/../`） | 9 / 9 | |

**关键点**：`../mods/` 不是 `io.open`，而是把相对路径交给引擎的字体/精灵加载器。这是"能读到其它模组的资源文件"，但不是"能任意读文件"。

## 4. 各类能力的主要项目

### 4.1 包内原生载荷（最值得关注）

| 项目 | 位置 | 说明 |
| --- | --- | --- |
| 3568677664 CN Patch for Rep+ 2.0.6.2 | `res/inject.bin`（PE）；`patcher.zip` 内 `patcher.exe` | 有 1 个 Lua 文件，2 处 `SaveModData` |
| 3570233241 lang_hack_rep+ 1.14 | `res/inject.bin`（PE）；`patcher.zip` 内 `patcher.exe` | 无 Lua 文件（标签 Tweaks / Graphics） |
| 3630337418 CN Patch for Rep+ [RGON] 1.6 | `res/inject.bin`（PE） | 有 1 个 Lua 文件；Lua 中没有引用 `inject.bin`、`.exe` 或 `patcher` |
| 836319872 External item descriptions 5.26 | zip：`Isaac Savegame Reader.zip` 内 `Isaac Savegame Reader.exe` | 按名称推断是存档读取工具 |
| 3769073098 External Item Descriptions: Online+ 2.29 | zip：`Isaac Savegame Reader.zip` 内 `Isaac Savegame Reader.exe` | 同上 |
| 2487500238 Descripcion de objetos Repentance 1.17 | zip：`savegame_reader.zip` 内 `savegame_reader.exe` | 同上 |
| 3778123093 Damn, Fiend Folio: RELOADED 1.8 | zip：`grabber game.zip` 内 `Grabber.exe` | |
| 2851063440 Damn, Fiend Folio Reheated 2.14 | zip：`grabber game.zip` 内 `Grabber.exe` | |
| 1348031964 Custom Stage API 2.42 | zip：`basementrenovator/scripts.zip` 内 2 个 exe、4 个 dll（名为 `Gibbed.*`）、3 个 bat、2 个 py | 按名称推断是存档格式工具 |

- 8 个 zip 共 13 个 exe/dll 成员，只读取了 zip 目录中的名称，未解压。
- 3 个 PE 文件的大小相同（562,688 字节），哈希不同，可能是同一工具的不同构建。
- 上面的"存档读取""格式工具"都是从文件名推断，**没有分析内容**。

### 4.2 控制台、游戏状态和跨模组

- **`luamod` 跨模组加载**：3503885496（Heaven's Call [Solar Update]）`rsaturn.lua:2342-2343` 两次调用 `Isaac.ExecuteCommand("luamod thefuture")` 与 `("luamod thefuture_2993558907")`。按命令名和参数推断，这会让控制台加载另一个工坊模组（2993558907，即 The Future）的 Lua；**未在游戏中验证**。
- `clearcache`：2880387531（Revelations Ch. 2）。
- `lockachievement`：6 项，共 77 处。会改变成就状态（具体内容未逐一核对）。
- `Isaac.ExecuteCommand(变量)`：14 项，76 处。例如 1348031964 的 `scripts/stageapi/room/roomHandler.lua:1023` 与 `extrarooms.lua:240`，命令来自房间数据。

### 4.3 动态执行（`load` / `dofile` / `loadfile`）

真实的动态执行 9 项、99 处（已剔除模组自己定义的 `load` 函数）：

| 项目 | 位置 | 输入来源 |
| --- | --- | --- |
| 1536643474 Revelations | `lua/revelcommon/core/commands.lua:30` `load("REVEL.DebugLog(" .. params .. ")")()` | `revprint` 控制台命令的参数（已读源码） |
| 2880387531 Revelations Ch. 2 | `scripts/revelations/common/core/commands.lua:98, 101` 同样结构 | 控制台参数（未逐行读） |
| 3778123093 Damn, Fiend Folio: RELOADED | `ffscripts/erfly/misc/commands.lua:10` `load("return " .. str)`，经 `parseStringToTable(str)` | 命令参数（调用方未逐行追踪） |
| 908404046 AlphaAPI | `main.lua:2135` `load(console_text)` | 游戏内调试控制台，仅在 `AlphaAPI.isDebugMode()` 且控制台打开时执行（已读源码） |
| 2403871374 Da Rules | `main.lua:96` `dofile("C:/Users/<某作者>/Documents/My Games/.../da rules_2403871374/" .. thing ...)` | 硬编码的 Windows 绝对路径，指向作者自己的 Documents 目录（该路径在别人机器上不存在；规则 LUA-PATH-ABS 漏了 `C:/` 形式，本计数未捕获） |
| 1290363695 EID Chinese Edition | `main.lua:128` `loadfile(sfile)`（`table.load`） | 数据表文件路径（调用方未追踪） |
| 2376005362 Encyclopedia | `main.lua:8` `dofile("scripts/filepathhelper")` | 模组内相对路径 |
| 846760924 Siren / ABPlus | `main.lua:5` `dofile("ABPlus/ABmain.lua")` | 模组内相对路径 |
| 3631023221 [RGON] Arknights : Terra | `tests/` 中 89 处 `dofile` / `io.open` / `loadfile`，另有 1 处在 `scripts/` 中 | 测试夹具；`main.lua` 中没有引用 `tests/` |

**误报**：3012430463、3338495603、3421182565、3680349610 的 `load(...)` 调用的是模组自己定义的 `local function load`（共 109 处），不是 Lua 的 `load`。

## 5. 误报来源

| 来源 | 证据 | 影响 |
| --- | --- | --- |
| 字符串文本命中关键字（"menu load"、"Binding of Isaac"、"discord"、"Dad's Wallet" 等） | 初版计数把字符串内容当代码，命中 `load(`、`steam` 等 | 已修复：关键字规则只作用于剥离字符串后的代码 |
| 模组自定义的 `load`、`debug`、`package` 同名表或函数 | 3012430463、3338495603、3421182565、3680349610（`load`）；3631023221（`debug.Log` 等） | 需要做作用域判断，正则无法区分 |
| 翻译文件被多个模组复制 | 3769073098 与 836319872 共享 `descriptions/rep/*.lua`（ru、ko_kr、uk_ua、vi、fr、ja_jp 等，每个约 200–280 KB） | 相同文件在多个项目中重复计数 |
| 同一个库的不同构建 | `dssmenucore.lua` 出现在 23 项，只有 16 个不同哈希（相同的 3 份在 3082060097、3406153547、3408993906 等） | 同名库内容不同，哈希无法覆盖整个家族 |
| 游戏自带的 `json.lua` | 169 项 `require "json"`，只有 5 项自带，且 5 份中只有 4 份哈希不同 | 不要把 `require "json"` 当成外部依赖 |
| 长行、压缩或生成的数据 | 149 行超过 2000 字符（13 项） | 多是翻译表和数据表 |
| 文件中的 `Lua` 标签与 `.lua` 文件不一致 | 57 项有 `.lua` 却没有 `Lua` 标签；2 项有标签却没有 `.lua` | 标签不是能力声明，不能用来判断 |
| 文件名撞车 | `require "tp.lua"` 与 LuaSocket 的 `tp` 模块同名 | 解析结果未核对 |

## 6. 最该先看的 10 个项目

按"代码或文件能做什么"排序，不代表恶意。

1. **3568677664 CN Patch for Rep+ 2.0.6.2**：包内 `res/inject.bin`（PE，562,688 字节，sha256 前缀 `977008ca`）与 `patcher.zip` 中的 `patcher.exe`。Lua 中没有引用它们，需要确认 patcher 如何使用 `inject.bin`。
2. **3570233241 lang_hack_rep+ 1.14**：同样的 `inject.bin`（sha256 前缀 `1630eea8`）与 `patcher.exe`；没有 Lua 文件。
3. **3630337418 CN Patch for Rep+ [RGON] 1.6**：`inject.bin`（sha256 前缀 `93b8f722`）；只有 1 个 Lua 文件。
4. **2487500238 Descripcion de objetos Repentance 1.17**：`eid_tmtrainer.lua:19` 用 `os.getenv("SYSTEMDRIVE")` 与 `os.getenv("USERNAME")` 拼出 `.../Documents/My Games/Binding of Isaac Repentance/log.txt`；`:115` 用 `io.open` 打开并 `seek` 读取（模组外文件，只读）；`main.lua:150`、`157` 通过 `../mods/` 读取兄弟模组字体；包内 `savegame_reader.exe`。本机日志中没有这个模组的运行记录，Linux 上拼出的路径可能为 nil，未验证。
5. **836319872 External item descriptions 5.26**：`main.lua:171–178` 的 `../mods/` 回退；`pcall(require, "")` 路径发现；包内 `Isaac Savegame Reader.exe`；135 个 Lua 文件。本机日志里有它的运行记录（`external item descriptions_836319872`）。
6. **3769073098 External Item Descriptions: Online+ 2.29**：`main.lua:706–713` 的 `../mods/`；同样的存档读取器 exe；168 个 Lua 文件；与第 5 项共享大量翻译文件。
7. **3503885496 Heaven's Call [Solar Update](RGON)**：`rsaturn.lua:2342–2343` 的 `Isaac.ExecuteCommand("luamod ...")` 会加载其它工坊模组；`ExecuteCommand` 66 处；`../` 14 处。
8. **1536643474 Revelations**：`commands.lua:30` 把 `revprint` 的参数拼进 `load(...)` 执行（§4.3）；`debug.*` 16 处；`_G` 8 处。
9. **3778123093 Damn, Fiend Folio: RELOADED 1.8**：`commands.lua:10` 的 `load("return " .. str)`；`ExecuteCommand` 50 处；包内 `grabber game.zip` 的 `Grabber.exe`。
10. **3631023221 [RGON] Arknights : Terra**：1,641 个 Lua 文件，含 `tests/` 测试夹具（`main.lua` 不引用）。夹具中有 `io.open` / `dofile` 读取游戏脚本、147 处 `package.loaded` / `preload` 写入，以及 `debug.getupvalue` / `setupvalue` 替换其它函数（`tests/closure_b_performance.lua:54–66`）。

**第二梯队**（未进入前 10）：2880387531 Revelations Ch. 2（控制台 `load` 2 处、`clearcache`、`_G` 37 处）；908404046 AlphaAPI（调试控制台 `load`，有门控）；2403871374 Da Rules（硬编码 Windows 路径的 `dofile`）；1348031964 Custom Stage API（zip 内 4 个 dll、2 个 exe，且 14 项中的 `ExecuteCommand` 参数来自房间数据）；3127536138（读取 REPENTOGON 目录的资源）。

## 7. 可行性结论

### 7.1 判断

**值得做，但做窄。** 做法是：

- 一个 **Lua 文本规则族**（剥离注释和字符串，用关键字规则，不做完整的数据流分析），报告"可以做"的证据。
- 一个 **包内清单**：列出每个条目中的 zip 成员、PE 文件（按文件头识别）、exe/dll，并把 PE 交给现有的 PE 扫描器（或另一个同事处理）。
- **不做**完整的 Lua 沙箱还原，也不做"恶意"判定。

理由：IL 扫描器对 Isaac 的 Lua 无能为力；Lua 层的信号虽少，但有 10–12 项值得人工看；包内的原生文件是更大的风险面。

### 7.2 规则草案（沿用 `docs/rules.md` 的家族格式，前缀 `LUA-`）

| 规则 | 类别 | 报告内容 | 默认严重度 |
| --- | --- | --- | --- |
| LUA-FILE-001/002 | files | `io.open/lines/input/output`；`os.remove/rename/tmpname` | warning；路径为绝对路径、含 `..` 或指向 `Documents/My Games` 时 critical |
| LUA-PROC-001/002 | process | `io.popen`；`os.execute` | critical |
| LUA-ENV-001 | environment | `os.getenv` | notice；读取 `USERNAME`、`SYSTEMDRIVE` 等时 warning |
| LUA-DYN-001 | dynamic-code | `load` / `loadstring` / `loadfile` / `dofile`，参数非字面量或来自控制台变量 | warning；参数来自控制台输入时 critical |
| LUA-DYN-002 | dynamic-code | `string.dump` | warning |
| LUA-NATIVE-001 | native | `package.loadlib`；`.so/.dll/.exe` 字符串 | critical |
| LUA-NET-001 | network | `require` socket / ssl / http / ltn12 / mime / smtp / ftp / url / tp；`mobdebug.listen` | warning（`listen` 为 critical） |
| LUA-MODPATH-001 | modules | 写 `package.path` / `cpath` / `preload` / `loaded` | notice；给其它模块名写 `loaded` 时 warning |
| LUA-REFL-001 | reflection-external | `debug.getupvalue` / `setupvalue` / `sethook` / `getregistry` | warning；`getinfo` / `traceback` 为 notice |
| LUA-SANDBOX-001 | sandbox | `_G`、`_ENV`、`setfenv`、`getfenv` | notice |
| LUA-GAME-001 | game-api | `ExecuteCommand`：字面量 notice；`luamod` warning（加载其它模组）；`clearcache`、`lockachievement`、`unlockapi` notice；非字面量 warning | 见左 |
| LUA-GAME-002 | game-save | `Isaac.Save/Load/Has/RemoveModData`、`GetPersistentGameData` | notice |
| LUA-PATH-001 | files | `../` 指向兄弟模组（`../mods/`）或 REPENTOGON 目录 | warning；指向游戏内容目录 notice |
| LUA-PATH-002 | files | 绝对路径字面量（`/Users/`、`/home/`、`C:/`、`C:\`） | warning |
| LUA-SAVE-001 | game-save | `log.txt`、`options.ini`、`save\d+.dat` 等路径，被 `io.*` 使用时 | warning；只出现在文本中为 notice |
| LUA-PAYLOAD-001 | payload | 包内任一文件的 PE 头（`MZ`）；zip 或资源中的 exe/dll | critical（同时转交 PE 扫描） |
| LUA-PAYLOAD-002 | payload | zip 内含 `.lua` | notice（列出成员，需单独扫描） |
| LUA-OBFUSC-001 | obfuscation | Lua 字节码（`\x1bLua`）；非 UTF-8 源文件 | critical（字节码）；notice（编码） |
| LUA-OBFUSC-002 | obfuscation | 不透明长字面量（≥256 字符，熵 > 5） | notice |
| LUA-OBFUSC-003 | obfuscation | 超过 2000 字符的代码行 | notice |
| LUA-REQ-001 | modules | `require` 非字面量参数 | notice |

- 本项目没有 `gameVerdict`。游戏自身的加载器不会拒绝任何模组，所以不要给规则写 `refused`。
- 作用域问题（同名的模组自定义 `load`）需要一个简单的规则：同一文件中若定义了 `function load` 或 `local function load`，则不报告对应的 `load` 调用。

### 7.3 体量估计（粗略，未读 `Wire.cs` 协议）

- 词法剥离（注释、普通字符串、长字符串）：约 300 行。
- 规则表与游戏 API 表：约 250 行。
- 包内清单（zip 目录、PE 文件头）：约 200 行。
- 报告接入（新的目标类型，或并列的规则包）：约 150 行。
- 测试与黄金样例：约 400 行。
- **合计约 1,100–1,300 行，1–2 周（一人）。**
- 仓库现状：`src` 约 5,759 行（含 `obj` 中的生成文件），`tests` 约 3,222 行。`rules/built-in-rules.v1.json` 当前有其它工作者未提交的修改，因此 Lua 规则**应放在独立的规则包文件中**，避免与他人冲突。

### 7.4 白名单（SHA-256 已知库文件）是否适用

**基本不适用。**

- 白名单的条目需要"发布者构建"作为溯源依据。Lua 库没有官方发布包，本次调研无法联网核对上游，所以目前**没有任何第三方 Lua 文件具备溯源依据**。
- 游戏自带的五个脚本（`enums.lua`、`json.lua`、`main.lua`、`mobdebug.lua`、`socket.lua`）在 507 项中**没有一个被逐字节复制**，白名单对它们没有实际命中。
- 相同文件的组：315 组、涉及 47 项，但都是小规模复制（最大的是翻译文件与 `dssmenucore.lua`）；同一个库的不同构建哈希各不相同（`dssmenucore.lua` 23 项、16 个哈希）。
- 如果一定要建立白名单，最多只能放：游戏自带的五个脚本（来源是本机安装，记为 `origin: local install appId 250900`）。目前 0 个第三方条目合格。

## 8. 未验证与边界

- **没有运行任何模组**。`io`、`os`、`debug`、`load` 在模组中的实际可用性只从二进制字符串和一条日志推断。
- 沙箱对 `dofile`/`loadfile`/`arg` 的置空**作用域未确定**；本机 99 处真实的 `dofile`/`loadfile`/`load` 调用是否报错，没有日志证据。
- **3 个 `inject.bin` PE**：只看了文件头、大小和哈希，**没有分析导入表或内容**，属于 PE 扫描器的范围。
- **8 个 zip 中的 13 个 exe/dll**：只读取了 zip 目录中的名称，未解压、未分析；"存档读取""格式工具"等描述只是根据文件名推断。
- **3 个 zip 中的 8 个 `.lua` 文件**未纳入 Lua 计数（分别是 3408837286 的 `ExampleMod.zip` 6 个、2851959966 的 `ffeid.zip` 1 个、2403871374 的 `DRCustomChallenge.zip` 1 个）。
- 工坊目录中的副本（`~/.local/share/binding of isaac afterbirth+ mods/`）**未扫描**，只扫描了工坊源目录。
- 本机日志只有 30 次 Lua 运行记录，不能代表全部工坊项的行为。
- 规则依据的是正则和字符串，**没有真正的 Lua 解析与数据流**。第 4、5 节中的"真实"与"误报"判断已经逐项对照源码或字符串，但不是穷尽的。
- 游戏二进制是 Rebirth 本体的，工坊里 Repentance 专用的 API（如 REPENTOGON 提供的部分）可能不在其中。

## 9. 复现

- 扫描脚本（只读，`python3 -I`）：`/home/newbe36524/.claude-tmp/claude-1000/-home-newbe36524-repos-hagi-hagicode-mono/74467871-d681-4599-ab95-025fe6420c4d/scratchpad/scan_isaac.py`
- 输出 JSON：同目录下 `isaac-scan2.json`（含每条命中的项目、文件和行号）。
- 修正后的 `require` 计数与控制台参数核对，使用的是同目录下的 `analyze2.py` 和内联命令，结果已写入第 3、4 节。
- 游戏二进制字符串：同目录下 `isaac.x64.strings.txt`。
