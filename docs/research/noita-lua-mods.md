# Noita 创意工坊模组：Lua 代码能做什么，以及是否值得做专门的扫描器

> 研究笔记，只读分析。范围：Steam 创意工坊 appId 881100（Noita），本机 974 个物品，下载时间均在最近 7 天内。
> 本笔记只陈述"代码能做什么"，并附证据（物品 ID、文件、行号、匹配的 API）。不判断任何模组是否恶意。

## 0. 范围、方法与未验证事项

**读了什么**

- 工坊内容：`~/.local/share/Steam/steamapps/workshop/content/881100/`，974 个物品，全部为目录，没有符号链接，没有压缩包。
- 游戏自带文件（只读）：安装目录 `~/.local/share/Steam/steamapps/common/Noita/` 下的 `tools_modding/`（READ_ME_FIRST.txt、lua_api_documentation.txt、luacheck_config.lua）、`mods/example/mod.xml`、`data/translations/common.csv`，以及 `noita.exe` 中的字符串（只取字符串，不反汇编）。
- 本机 Proton 配置目录中的存档结构（只列目录，未读配置内容）。

**没有做什么**

- 没有运行游戏，没有加载任何模组，没有执行任何模组中的文件。
- 没有扫描任何 `.dll`。唯一的 `.dll` 是 `3798312187/lua_modules/@noita-ts/ffi/hde32.dll`，只列出，没有打开。
- `companion/NoitaF5F8.bin`（3835902155）只计算了 SHA-256，没有解析其内容。
- 没有使用 `repos/Steam-Workshop-Data`。
- 没有 `git commit` / `push`，没有改动其他仓库文件。

**方法**

1. 清单（`inventory.py`）：每个物品的文件数、扩展名、根目录 `mod.xml` 的属性（只读根目录的 `mod.xml`，注释先去掉）、非上传类型文件、隐藏目录、原生或可执行类文件。
2. Lua 扫描（`scan_lua.py`）：词法器去掉注释，把字符串与代码分开，再按规则做正则匹配，记录文件与行号。字符串类规则只在字符串字面量内匹配。
3. 能力分组（`calls.py`、`analyze.py`）：按每个物品根目录 `mod.xml` 的 `request_no_api_restrictions` 取值（`1`、`0`、未声明）分组，统计每个物品实际调用了哪些库函数。
4. 证据抽查：对每一类高风险调用，都回到源文件看上下文，排除注释、字符串和同名的本地函数。

所有脚本保存在会话 scratchpad 中（`~/.claude-tmp/.../scratchpad/noita/`），未入库。

**未验证（明确说明）**

- **运行时沙箱行为未验证。** 第 2 节中"默认沙箱不开放 io/os"等结论来自游戏自带文档与注释，没有在游戏里跑过。
- 计数是**文本匹配**，不是可达性分析。一个调用可能位于从不执行的分支中，也可能是 mod 自己定义的同名函数（已抽查，但不是逐条核对）。
- 只读取了根目录的 `mod.xml`。6 个物品有嵌套的 `mod.xml`，全部声明为 `0` 或未声明。
- 本机的 `mods_sandbox_enabled` 当前值未知：Proton 配置里只有 `save00`–`save06`，没有 `save_shared/config.xml`。

## 1. 结论摘要

| 数字 | 含义 |
| --- | --- |
| **974 / 906** | 工坊物品总数 / 含 `.lua` 的物品数。Lua 共 18,168 个文件，2,445,129 行，100.7 MB。 |
| **2** | 声明 `request_no_api_restrictions="1"` 的物品（3504301317、3835902155）。两者都没有直接调用 `io.`/`os.`，但都用 FFI 访问原生代码。 |
| **50** | 调用了 `io`/`os`/`debug`/`package` 的物品。其中 40 个声明为 `0`，10 个未声明，**没有一个声明为 `1`**。 |
| **6** | 能启动外部进程（`os.execute` 或 `io.popen`）的物品。 |
| **15** | 通过 `ffi.C.*` 调用原生 Win32 或 libc 函数的物品（另有 1 个 `.dll`、1 个 `.bin` 随包附带）。 |

## 2. 游戏自身的沙箱与权限事实

| 事实 | 来源（均在游戏安装目录内） |
| --- | --- |
| 默认模组只能用 table、string、math、bit 库和游戏 API。要用 `os.*`、`io.*`，必须在 `mod.xml` 中声明 `request_no_api_restrictions="1"`。 | `mods/example/mod.xml` 与 `mods/nightmare/mod.xml` 的注释 |
| 文档列出的 `Mod*` API 包括 `ModTextFileSetContent`、`ModLuaFileAppend`、`ModLuaFileSetAppends`、`ModImageMakeEditable`/`SetPixel`、`ModMaterialsFileAdd`。其中 `ModTextFileSetContent`、`ModLuaFileAppend`、`ModLuaFileSetAppends` 等文档写明"只在 init.lua 中可用"。 | `tools_modding/lua_api_documentation.txt`，第 366–370、378–379 行 |
| `dofile`、`dofile_once` 是文档列出的 API。`loadfile` 没有列入文档。但 `noita.exe` 内置的 `dofile` 包装函数会调用 `loadfile`，说明游戏自己的 Lua 环境里有 `loadfile`；它是否对模组沙箱开放，**未验证**。 | `lua_api_documentation.txt` 第 406–407 行；`noita.exe` 字符串 `loadfile( filename )` 与 `dofile=function(filename) … loadfile(filename) …` |
| 游戏有一个全局的"不安全模组"选项（配置键 `mods_sandbox_enabled`）。开启时的提示文字是："Enabling unsafe mods gives all installed mods full access to your computer. Are you sure?"（开启不安全模组后，所有已安装的模组都会获得对电脑的完全访问权限）。 | `data/translations/common.csv`（`menu_mods_sandboxoffareyousure`）；`noita.exe` 中的键名 |
| 开启不安全模组时，**工坊模组不能启用**。提示文字："Workshop mods cannot be enabled while unsafe mods are on."。 | `common.csv`（`menu_mods_workshopsandboxnotification`） |
| 游戏自带说明：声明了 `request_no_api_restrictions="1"` 的模组"不能通过 Steam 工坊使用"。工坊上传工具只上传以下扩展名：`txt csv bmp xml png lua frag vert bank bin plz`。 | `tools_modding/READ_ME_FIRST.txt` |
| 但工坊内容中有 `.dll`（1 个）、`.bat`、`.vdf`、`.json`、`.md`、`.jpg`、`.vscode/`、`.vs/`，以及 `node_modules/`。这说明**扩展名过滤只在游戏的上传工具里，Steam 本身不强制**。扫描器不能依赖"工坊只接受某些类型"这一前提。 | 本机工坊内容（第 3 节） |
| `lua_debugging.txt` 写明：用 `-debug_lua` 启动会启用"沙箱逃逸"，不应在有不受信任模组时使用。 | `tools_modding/lua_debugging.txt` |

**对扫描器的含义**：`request_no_api_restrictions="1"` 是一个**游戏自己的裁决点**：文档说它不能走工坊，而工坊里却有 2 个这样的物品。这一矛盾没有查清（见第 7 节）。另外，`ModTextFileSetContent` 等"覆盖游戏文件"的 API 是文档化的正常用法，不能等同于沙箱逃逸，规则里要分开处理。

## 3. 清单事实

- 物品：974 个。每个物品的根目录都有 `mod.xml`。0 个符号链接，0 个非目录条目。
- 文件：169,941 个，共 2.32 GB。其中 PNG 101,049、XML 44,082、TXT 5,468、`.bank` 122、`.plz` 635、CSV 207、Lua 18,168。Lua 只占总体积的约 4%。
- `request_no_api_restrictions`（根目录 `mod.xml`）：`"1"` 2 个，`"0"` 652 个，未声明 320 个。
- 有嵌套 `mod.xml` 的物品 6 个（3823330965、3722044982、3511768314、2572385079、3357618827、3632146313）。嵌套文件全部为 `0` 或未声明。
- 不可上传类型的文件，出现在 7 个物品中：
  - `3511768314`（Wand DBG）：`mod_upload.bat`、`mod.vdf`，以及 `release/wand_dbg/` 下的副本。
  - `3798312187`：`lua_modules/@noita-ts/ffi/hde32.dll`（**唯一的 `.dll`**）。
  - `3035468502`（Noita Arena）：`node_modules/pngjs/package.json`、`package-lock.json`、`content/default_presets/*.json`。
  - `3576922658`：`token.json`（只记录键名：`expiration`、`token`，**值未记录**）。
  - `3709450644`、`3716720604`、`3763284927`：JSON、README、JPG 等。
- 开发残留：32 个物品含隐藏路径（`.vscode/`、`.vs/`、`.claude/`、`.code_gen/`、`.luarc.json` 等）；10 个物品含 `lua_modules/`（noita-ts 运行时）。
- 巨大文件：`3704128519`（Speedrunner Bingo）含 `crash_investigation/noita.exe_listing.txt`，**337 MB**，内容是 `noita.exe` 的反汇编列表（XREF 格式，6,266,858 行）。`3492542600` 的 421 MB 为 `.bank` 音频文件（RIFF 头）。
- `workshop_id.txt` 只出现在 1 个物品中（3763284927）。

## 4. 能力统计（按 `request_no_api_restrictions` 分组）

"物品数"指至少调用一次的物品。"0 / 未声明 / 1"列出三种声明下的物品数。

| 能力（代码中的调用） | 物品数 | 0 / 未声明 / 1 | 说明 |
| --- | ---: | --- | --- |
| `io.*`（`io.open` 37、`io.write` 13、`io.popen` 1） | 40 | 31 / 9 / 0 | 文档：需要 `=1`。写入模式的 `io.open` 出现在 10 个物品中。 |
| `os.*`（`clock` 9、`execute` 6、`time` 6、`getenv` 3、`date` 3、`remove` 2、`rename` 2、`exit` 1） | 20 | 18 / 2 / 0 | 文档：需要 `=1`。 |
| `debug.*`（`traceback` 9、`getinfo` 5 等） | 15 | 11 / 4 / 0 | 文档：需要 `=1`。 |
| `package.*` | 2 | 1 / 1 / 0 | 文档：需要 `=1`。 |
| 合计：`io`/`os`/`debug`/`package` | **50** | **40 / 10 / 0** | 声明与代码不一致：代码调用了默认沙箱不开放的库。 |
| `loadfile` / `load` / `loadstring` | 64（`loadfile` 50、`load` 19、`loadstring` 9） | 39 / 25 / 0 | 动态代码。`loadfile` 未文档化。 |
| `ffi` 相关调用（含 nxml 的可选 `pcall(require ffi)` 写法） | 79 | 56 / 21 / 2 | 大部分是可选加载，见第 6 节。 |
| `ffi.cdef` | 20 | 14 / 4 / 2 | 定义原生函数签名。 |
| `ffi.C.*`（原生 Win32/libc） | **15** | 11 / 2 / 2 | 包括 `fopen`/`fread`/`fwrite`（10 个，来自 `lib/wak.lua`）、`GetModuleHandleA`、`GetProcAddress`、`VirtualAlloc`、`VirtualProtect`、`AddAtomA`、`CreateProcessW`（经 `proc()` 包装）。 |
| `ffi.load`（加载原生库） | 6 | 不适用 | `pollnet`、`SDL2`、`luajit_minhook.dll`、`hde32`。 |
| 进程启动（`os.execute` / `io.popen`） | **6** | 5 / 1 / 0 | `1984977713`、`3576922658`、`2894298700`、`3035468502`、`3375938501`、`3777190079`。 |
| 修改游戏数据文件（`ModTextFileSetContent`） | 320 | 240 / 80 / 0 | 2,086 处调用，其中 841 处在 init.lua；**944 处参数不是字面量**（计算得出）。字面量目标以 `data/` 为主，如 `data/translations/common.csv`、`data/biome/_pixel_scenes.xml`、`data/shaders/post_final.frag`。 |
| 追加 Lua 到游戏/其他模组文件（`ModLuaFileAppend`） | 360 | 241 / 119 / 0 | 1,893 处，其中 1,589 处在 init.lua；26 个物品在 init.lua 之外调用（文档写"只在 init.lua"，但被 init 加载的代码中调用未必失效，这只是线索）。 |
| 写入模式的 `io.open` | 10 | — | 见第 5 节的具体物品。 |
| 读取/写入存档或配置路径 | 见下 | — | `save00/persistent/flags`（3734028209、3817016540、3836667505）；`save00/mod_config.xml`（2894298700、3632743816、3810570650）；`save_shared/config.xml`（3638295316、3814080781）。 |
| 运行时网络（WebSocket 客户端 / 本地监听 / 本地 HTTP 服务） | 3 | — | `3704128519` 连接 `wss://speedbingo.evaisa.dev`；`1984977713` 与 `3576922658` 监听 `127.0.0.1:9777`（WebSocket）与 `127.0.0.1:8777`（HTTP）。 |
| `require('socket')` | 13 | 7 / 6 / 0 | **全部在 `test.lua` 或 `benchmark.lua` 中**，是库自带的测试/基准文件，不是运行时代码。 |
| 读取工坊目录根（`../../workshop/content/881100/`） | 1 | 1 / 0 / 0 | `2894298700`（Mod Manager）。 |
| 函数挂钩（MinHook） | 1 | 1 / 0 / 0 | `3638295316` 加载 `luajit_minhook.dll`，挂钩 `SDL_PollEvent`（输入轮询）。 |
| 写入游戏进程内固定地址 | 1 | 1 / 0 / 0 | `3704128519`：`ffi.cast("int*", base + 0x00e0761c)[0] = 0`（bingo.lua:705）。 |
| 可执行内存（`VirtualAlloc` 以 `PAGE_EXECUTE_READ_WRITE`、`VirtualProtect`） | 1 | 未声明 | `3798312187`（noita-ts ffi 库）。 |
| URL 字面量 | 19 | — | 多为维基、Steam、Discord、GitHub 链接，没有对应的调用。 |
| 嵌入的二进制/编码数据 | 4 | — | 见第 6 节。 |

## 5. 每类风险的代表物品（"可以做"的证据）

以下列出证据，不作恶意判断。行号为该文件中的行号。

**进程启动（6 个）**

- `3035468502` Noita Arena（decl=0，1,315 个文件）：`files/scripts/gamemode/main.lua:1002` `io.popen([[dir "…" /b]])`，folder 来自模组路径拼接；`:17` `os.execute("start explorer \"…\"")`。
- `2894298700` Mod Manager（decl=0，detail 脚本统计的 io/os 相关命中共 28 处）：`modmanager_api.lua:213` `os.execute("start steam://openurl/…?id="..mod_id)`，`mod_id` 是参数；`:258` `start explorer`。同一物品还读取 `save00/mod_config.xml`，并引用 `../../workshop/content/881100/`。
- `3777190079` Evening the Odds（decl=0）：`files/noitool.lua:58` `os.execute('cmd /c start "" "' .. url .. '"')`，`url` 未转义；`:77` `copy_to_clipboard` 只把单引号转义为 `''`，然后把文本放进 `powershell -Command "…"`。**双引号在两条路径上都没有转义。**
- `1984977713` Cheatgui（decl=0）与 `3576922658` Cheatgui DG-LAB version（未声明）：`cheatgui.lua:819` `os.execute("start http://localhost:8777/index.html?token=" …)`。
- `3375938501` Skin Editor（decl=0）：`files/scripts/gui/skins.lua:778` `os.execute("start \"\" \"data\\evaisa.arena\\skins\"")`。

**原生代码、FFI 与内存（15 个 `ffi.C` 物品中的代表）**

- `3835902155` F5 存档 / F8 读档（**decl=1**）：
  - `companion/NoitaF5F8.bin`（57.0 KB，SHA-256 `18af3fff…f553`）。`companion/SHA256.txt` 中的清单与之一致；Lua 启动代码会先校验哈希（init.lua:131–158）。
  - 校验通过后，把辅助程序写到 `%APPDATA%\NoitaF5F8\local-helper-<哈希前 16 位>.exe`，然后用 `CreateProcessW` 启动（init.lua:174–196）。
  - 同一文件还用 kernel32 的 `CreateFileW`、`WriteFile`、`ReadFile`、`MoveFileExW`、`DeleteFileW`、`CreateDirectoryW`、`GetEnvironmentVariableW`（init.lua:72–81）。
  - `START_HERE.txt` 写明：此模组"仅限本地不安全模组"，且要求禁用工坊副本。
- `3504301317` Sticky Fingers（**decl=1**）：`files/engine.lua:123–163` 用 `ffi.cast` 把游戏内地址转成函数指针，并调用 `fire_mouse_down_event`/`fire_mouse_up_event`；`files/scan.lua:33–99` 用 `GetModuleHandleA(nil)` 取得游戏自身模块，并在其节区中搜索字节。
- `3798312187` Negative Streak（Workshop Version，未声明）：内含 `lua_modules/@noita-ts/ffi/`（唯一的 `hde32.dll`）。`dist/index.lua` 中有 `VirtualAlloc`（以 `PAGE_EXECUTE_READ_WRITE`，约第 296 行）、`VirtualProtect`（225、236 行）、`AddAtomA`/`FindAtomA`（203–206 行）。
- `3704128519` Speedrunner Bingo（decl=0）：`bingo.lua:42` `SERVER_URL = "wss://speedbingo.evaisa.dev"`；`:131` `pollnet.open_ws(SERVER_URL)`；`:705` 向游戏进程固定偏移写入。另有 `require("noitapatcher")`，该依赖不在此物品中。
- `3638295316` Randomized Inputs（decl=0）：`lib/minhook.lua:5–7` 用 `ffi.load(path .. "/luajit_minhook.dll")` 加载 MinHook（DLL 不在此物品中）；`files/hook.lua:403` 挂钩 `SDL_PollEvent`；`hook.lua:26` 读取配置路径。

**网络（本地监听）**

- `1984977713` Cheatgui、`3576922658` Cheatgui DG-LAB version：`console.lua:316–318` 以 `lib_pollnet.listen_ws("127.0.0.1:9777")` 和 `serve_http("127.0.0.1:8777", …)` 启动本地服务；`pollnet.lua:62` 指向 `mods/cheatgui/bin/pollnet.dll`（**未随物品提供**）。`3576922658` 内含 `token.json`（见第 3 节）。

**写入模组目录之外、或读取游戏安装目录**

- `2119139011` Material Randomizer（decl=0）：`files/new_materials.lua:6` `io.open("C:/Program Files (x86)/Steam/steamapps/common/Noita/" .. filepath, "r")`；`files/randomizer.lua:1501` `io.open(output_file, "w")`；另有 `lib/wak.lua` 的 `ffi.C.fopen`（10 个物品共用）。
- `3058541733`（剑仙技能组，未声明）：`scripts/translatestextinit.lua:34` `io.open("translations.csv", "w+")`。
- `3763284927`（Pankki Kauppa，decl=0）：`files/log.lua:28,42` 写入日志文件。

**存档与配置**

- `save00/persistent/flags`（3 个物品）、`save00/mod_config.xml`（3 个物品，含 2894298700）、`save_shared/config.xml`（2 个物品，含 3638295316 的配置读取）。

**动态代码**

- `loadfile` 50 个物品、`load` 19 个、`loadstring` 9 个。多数是 `dofile`/`loadfile` 配合拼接路径。这一类没有列举单个物品，见第 6 节的噪声分析。

**其他**

- 用于拼接 shell 命令的参数（`3777190079`、`3035468502`）见上。
- `3572746083`、`3581809694`、`3705021946` 等 13 个物品中的 `require("socket")` 都在测试或基准文件里，没有运行时调用。

## 6. 误报来源

**共享库（按整文件 SHA-256 分组）**

- 在 3 个及以上物品中出现的完全相同的非空 Lua 文件：111 组，覆盖 190 个 Lua 物品（占 906 个中的 21%）。
- 最常见的几组（物品数）：`nxml.lua`（17、12、7、6、5、4 等多个版本，共 133 个物品的路径含 nxml）；`lib/xml2lua/` 下的 `tree.lua`、`dom.lua`、`print.lua`（各 12）、`xmlparser.lua`（11）；`lib/wak.lua`（10，含 `ffi.C.fopen`）；`json.lua`、`base64.lua`、`smallfolk.lua`、`polytools/*`（各 4）。
- 空文件（0 字节，SHA-256 `e3b0c442…`）在 21 个物品中出现，是纯噪声。
- **nxml 的可选 FFI 写法**：`local ffi = nil; pcall(function() ffi = require("ffi") end)`。它是 56 个 `request=0` 物品中大多数 `ffi` 命中的来源，本身不是原生调用。

**其他误报**

- `P-SHELL`：规则把英文动词 "bash"（如 "bash them with it"）当成 shell 命中（2428843122）。规则需要改成按命令上下文匹配。
- `S-SAVE`：`player.xml` 命中 85 个物品，但多数是游戏的实体文件路径（如 `data/entities/…/player.xml`），不是存档。只有 `save00/`、`save_shared/`、`persistent/flags`、`mod_config.xml`、`LocalLow` 才是存档相关。
- `M-OTHERMOD`（`ModSettingGet` 等）命中 433 个物品，多数只读取自己的设置，无法静态区分自己和别人。
- `dofile` 命中 17,000 多处（10,705 处读取 `data/`，6,897 处读取 `mods/`）。这是正常的加载方式，不应计为风险。
- `ModLuaFileAppend` 的 `mods/<名字>` 目标（例如 `mods/mnee/bindings.lua`、`mods/raksa/…`、`mods/quant.ew/…`）可能是模组之间的正常集成，也可能是自己的文件；没有安装目录名就无法区分。
- 嵌入数据：`3825300539` 把 PNG 写成十进制转义的 Lua 字符串（`\137\080\078\071…`）；`3813350195` 与 `3772548210` 有 base64 块（后者解码后是一段带 GitHub 来源的 JSON）；`3357618827` 是 0/1 位串。这些是数据，不是代码。
- `3704128519` 的 337 MB `noita.exe` 反汇编列表是可读的文本，不是 Lua，不在本扫描范围内，但值得单独说明。

## 7. 没有查清的问题

1. **`request_no_api_restrictions="1"` 的工坊物品为什么存在。** 文档说它们不能走工坊。两个物品（3504301317、3835902155）都在本机工坊目录里。可能是下载时间或游戏版本差异，也可能是规则没有被强制。没有运行游戏，无法确认它们是否会被游戏拒绝启用。
2. **声明为 `0` 或未声明，却调用 `io`/`os`/`debug`/`package` 的 50 个物品。** 按文档，这些调用在默认沙箱中不可用，会在运行时出错。也可能是死代码，或位于被 `pcall` 包住的分支中。未验证。
3. **`loadfile` 与 `require` 在默认沙箱中是否可用。** 文档没有列出；`noita.exe` 的 `dofile` 包装调用了 `loadfile`，但模组是否能直接调用，未验证。
4. **本机的 `mods_sandbox_enabled` 当前值。** 本机的 Proton 配置里没有 `save_shared/config.xml`。
5. **缺失的原生依赖。** `3704128519` 依赖 `noitapatcher` 与 `pollnet`；`1984977713` 与 `3576922658` 依赖 `mods/cheatgui/bin/pollnet.dll`；`3638295316` 依赖 `luajit_minhook.dll`；这些文件都不在工坊物品里。它们可能来自其他模组，或者用户手动安装。
6. **`token.json`（3576922658）中的 `token` 值** 是一个本地会话令牌，未在本笔记中记录。

## 8. 最值得先看的 10 个物品

按证据强度与风险组合排序，不代表恶意判断。

1. **3835902155** F5 存档 / F8 读档（decl=1）：随包附带原生辅助程序，经 `CreateProcessW` 启动；内含 `companion/NoitaF5F8.bin`（SHA-256 与清单一致）与 `CompanionSource.txt`（源代码文本）。
2. **3504301317** Sticky Fingers（decl=1）：经 FFI 访问游戏内存，调用引擎函数指针，搜索自身节区。
3. **3638295316** Randomized Inputs（decl=0）：加载 MinHook DLL，挂钩 `SDL_PollEvent`；读取配置路径。
4. **3704128519** Speedrunner Bingo（decl=0）：连接远程 WebSocket；向游戏进程固定偏移写入；内含 337 MB 的 `noita.exe` 反汇编列表。
5. **1984977713** Cheatgui（decl=0）：在 127.0.0.1 上开启 WebSocket 与 HTTP 监听；`os.execute` 打开带令牌的 URL；多处 `io.open`。
6. **3576922658** Cheatgui DG-LAB version（未声明）：与 5 相同的代码；物品内含 `token.json`（只记录键名）。
7. **3777190079** Evening the Odds（decl=0）：`os.execute` 拼接 `cmd /c start` 与 PowerShell 命令，双引号未转义。
8. **3035468502** Noita Arena（decl=0）：`io.popen` 执行 `dir`，`os.execute` 调用 `explorer`；物品有 1,315 个文件，含 `node_modules/` 的 package 元数据。
9. **2894298700** Mod Manager（decl=0）：`os.execute` 打开 `steam://` 链接并拼接 `mod_id`；读取 `save00/mod_config.xml`；引用工坊根目录。
10. **3798312187** Negative Streak（Workshop Version，未声明）：内含唯一的 `.dll`（`hde32.dll`），以及 noita-ts FFI 库中的 `VirtualAlloc` RWX 与 `VirtualProtect`。

（备选：2119139011 Material Randomizer，写入绝对路径与读取 Steam 安装目录。）

## 9. 可行性判断

### 9.1 结论

**值得做，但只做一个窄的 Lua 文本扫描器，不值得把它接到现有 PE/IL 引擎上。**

理由：

1. **风险集中。** 真正有高风险能力的物品约 10–20 个，其余多是共享库或数据包。扫描价值在于把这少数物品挑出来，并说明它们调用了什么。
2. **格式不同。** Lua 是纯文本，没有 PE、没有 IL，现有引擎的解析层（元数据、IL 解码、反编译取证）几乎都用不上。可以复用的只有报告外壳、规则包结构、裁决字段（`gameVerdicts`）与白名单的思路。
3. **误报率高，必须先处理。** 不做共享库白名单，证据会被 nxml、xml2lua、wak.lua 等淹没；不区分 `test.lua` 与 `benchmark.lua`，会把 13 个物品的 `socket` 误报为网络。
4. **原生代码仍是另一个问题。** 本项目的 `.dll`、`.bin`（如 F5/F8 的辅助程序）不应在 Lua 扫描器里分析，应交给 PE 扫描器（与 tModLoader、Slay the Spire 的工作互相配合）。

**替代方案**：如果平台只需要这 10 个物品的清单，一次性审计脚本加一份说明可能比专门的扫描器更划算。专门扫描器的价值在于**每次安装或订阅时自动检查**。

### 9.2 建议的规则族（与 `SD-*` 同风格，前缀 `SL-*`）

规则结构沿用 `rules/built-in-rules.v1.json` 的字段：`id`、`category`、`explanationKey`、`kind`（新增 `lua-call` / `lua-string` / `item-file`）、`severity`、`gameVerdicts`、`match`。

| 规则 | 类别 | 检测 | 严重度（默认） | 备注 |
| --- | --- | --- | --- | --- |
| `SL-SANDBOX-001` | `sandbox` | `io.`/`os.`/`debug.`/`package.` 调用，且 `mod.xml` 未声明 `"1"` | `warning` | 声明为 `1` 时为 `notice`；Noita 工坊副本声明 `1` 时 `gameVerdicts: refused`（依据游戏文档，未运行验证）。 |
| `SL-PROCESS-001` | `process` | `os.execute`、`io.popen` | 字面量 `notice`，拼接或变量参数 `critical` | 与 `SD-PROCESS` 同一约定：计算出的参数为 `critical`。 |
| `SL-PROCESS-002` | `process` | 字符串中的命令形态（`cmd /c`、`powershell -`、`start `、`steam://openurl`、`explorer`） | `notice` | 必须按命令上下文匹配，不能只匹配单词（排除 "bash"）。 |
| `SL-NATIVE-001` | `native` | `ffi.load(路径)` | `warning` | 路径是计算得出时升为 `critical`。 |
| `SL-NATIVE-002` | `native` | `ffi.C.*` 调用原生 Win32/libc 名（`fopen`、`GetModuleHandleA`、`GetProcAddress`） | `warning` | |
| `SL-NATIVE-003` | `native` | `VirtualAlloc`/`VirtualProtect` 使用可执行保护（`PAGE_EXECUTE*`），或 `CreateProcessW`/`WriteProcessMemory`/`CreateRemoteThread` | `critical` | 对应 `SD-INJECT`/`SD-PROCESS-006`。 |
| `SL-HOOK-001` | `hooking` | MinHook（`mh_initialize`、`create_hook`）或其他挂钩库 | `warning` | 对应 Harmony 挂钩的概念。 |
| `SL-MEM-001` | `memory` | `ffi.cast(…, base + 常量)[0] = …` | `critical` | 写入游戏进程内固定地址。 |
| `SL-NET-001` | `network` | `pollnet.open_ws`、`listen_ws`、`serve_http`、`socket.connect`；`require("socket")` 位于非测试文件中 | 出站 `warning`，本地监听 `warning`，测试/基准文件中的 `socket` `notice` | 测试/基准文件按路径识别（`test.lua`、`benchmark.lua`）。 |
| `SL-FILE-001` | `files` | `io.open` 写入模式（`w`、`a`、`w+`），或 `fopen` 写入 | `warning` | 路径为绝对路径（盘符或 `Program Files`）时 `critical`。 |
| `SL-SAVE-001` | `save-data` | 字符串命中 `save00/`、`save_shared/`、`persistent/flags`、`mod_config.xml`、`LocalLow` | 读 `notice`，写 `warning` | 排除 `player.xml`（实体路径）。 |
| `SL-OTHERMOD-001` | `cross-mod` | 引用工坊根目录，或写入 `mods/<其他>/` 下的文件 | `warning` | 需要知道自己的安装目录名，否则只能按字面量判断。 |
| `SL-GAME-001` | `game-data` | `ModTextFileSetContent`、`ModLuaFileAppend`、`ModLuaFileSetAppends`、`ModImageMakeEditable`/`SetPixel`、`ModMaterialsFileAdd` | `notice` | 不在 init.lua 中调用，或目标为 `mods/<其他>/` 时 `warning`；`ModLuaFileSetAppends` 替换他人列表时 `warning`。 |
| `SL-DYN-001` | `dynamic-code` | `load`/`loadstring` 的参数为计算得出，或 `loadfile`/`dofile` 的路径为计算得出 | `warning` | 字面量 `dofile("data/…")` 不报。 |
| `SL-OBF-001` | `obfuscation` | Base64 字面量 ≥ 1024 字符；转义序列 ≥ 40 个；`string.char` 参数 ≥ 16 个；单行 ≥ 1500 字符 | `notice` | 与 `SD-OBFUSC-004/008` 的阈值一致。 |
| `SL-PAYLOAD-001` | `payload` | 字符串解码后含可执行文件魔数（MZ、ELF、Mach-O）或 PNG 等被嵌入的数据 | `notice` | PNG 不报，PE/ELF 报。 |
| `SL-ITEM-001` | `payload-file` | 物品根目录含 `.dll`、`.so`、`.dylib`、`.exe`、`.bin`、`.bat`、`.vdf` 等 | `notice` | 只列出，移交 PE 扫描器（不属于 Lua 扫描范围）。 |
| `SL-SECRET-001` | `credential` | 文件名为 `token.json`、`*.key`、`.env`；或字面量含 `token=`、`password=` 且为键值对 | `warning` | 报告只写键名与文件，不写值。 |
| `SL-PACKAGE-001` | `packaging` | `node_modules/`、`.vs/`、`.vscode/`、`.claude/`、`mod_upload.bat`、`*.vdf`、`*.sln` | `notice` | 对应 `SD` 的"folder-level"检查，当前引擎不做。 |

### 9.3 白名单（SHA-256）是否适用

**适用，但要改造。** 整文件 SHA-256 对 Lua 同样精确，因为 Lua 库是纯文本，同一个版本的文件字节完全一致。

- 候选：`nxml.lua`（17 个物品完全相同，15,073 字节，另有 10 余个版本）、`lib/xml2lua/` 的 5 个文件（各 11–12 个物品）、`lib/wak.lua`（10 个物品）、`json.lua`、`base64.lua`、`smallfolk.lua`、`polytools/*`（各 4 个物品）。共 111 组。
- **来源不能靠磁盘上的文件判断。** `.NET` 白名单要求"checked origin"（上游发布包中的字节）。Lua 没有 NuGet 之类的权威来源，每个条目都要给出上游仓库地址与提交号，需要人工核对。本笔记只能说明"这些文件彼此字节相同"，不能说明"它们就是上游版本"。
- **白名单的效果要与 .NET 不同。** `.NET` 中，白名单文件"不再读取，静默通过"。但 `wak.lua` 有 `ffi.C.fopen`，`nxml.lua` 有可选的 `ffi` 写法。如果白名单直接静默，会把这些能力隐藏掉。建议改为：白名单文件只报一条 `reportAs` 记录（如 `SL-LIB-001: allowlisted lua library nxml <版本>`），能力规则照常运行，但在报告里标注"来自已知库"。

### 9.4 规模估计

- 词法器（注释、短字符串、长字符串）：约 200 行。
- 规则引擎与匹配器（字面量参数分类、按行号报告、同一调用只报一次）：约 300–400 行。
- 物品清单与 `mod.xml` 读取：约 200 行。
- 白名单（Lua 库哈希）与报告格式：约 200 行。
- 测试（含 `test.lua`/`benchmark.lua` 的误报用例）：约 400 行。
- 规则包（JSON）：约 300–400 行。
- **合计约 1,200–1,800 行 C#（不含规则包）**，对比现有仓库的 8,795 行 C#（`src/` 与 `tests/`）。

本笔记中的 Python 原型（约 350 行）已能复现本节的全部计数，可以作为设计参考，但不应直接入库。

## 10. 复现提示

- 数字可以复现，但依赖正则与词法器。换一种实现（比如接入真正的 Lua 解析器）结果可能略有变化。
- 所有脚本都以 `python3 -I` 运行，只读取工坊目录，没有执行任何文件。
- 若要入库，建议把规则与阈值写进规则包，而不是硬编码在脚本里。
