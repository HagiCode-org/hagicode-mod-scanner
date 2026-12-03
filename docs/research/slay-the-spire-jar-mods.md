# Slay the Spire 创意工坊 Mod 静态扫描可行性研究(appId 646570)

- 日期:2026-12-02
- 范围:`~/.local/share/Steam/steamapps/workshop/content/646570/` 下 966 个条目(近 7 天下载)
- 方法:只读。没有运行任何 jar、py、pyc、exe、dll、so;没有解压任何归档。`.class` 用标准库 `zipfile` 在内存中读取,再由自写的常量池解析器(标准库,约 90 行)解析。未联网。`.dll`、`.so`、`.pyd`、`.exe` 只统计了文件名、大小与 SHA-256,没有解析内容。
- 其他会话的 `.dll` 扫描未受影响,本研究没有调用扫描器。
- 本文件是本次唯一新增的仓库文件。分析脚本在会话草稿目录 `/home/newbe36524/.claude-tmp/claude-1000/-home-newbe36524-repos-hagi-hagicode-mono/d70ce54a-ca6b-464e-a2cf-f2252855f3e2/scratchpad/`(`analyze.py`、`pass2.py`、`pass3.py`、`final2.py`),未提交。
- 规则 ID 在本研究中以 `JV-` 前缀标注;第 8 节给出的草案统一为 `SD-JVM-` 前缀。

"可以做" 指常量池或字节中有对应的引用。它不证明代码会执行这些操作,也不构成恶意判断。

---

## 1. 结论

- **值得做一个单独的扫描器**,但它必须是新的 JVM 类文件引擎,不能复用现有 .NET IL 引擎。范围应收窄到:Java 类文件常量池、zip 结构、捆绑的解释器和原生文件清单。
- **理由**:游戏自带的加载器没有权限或沙箱声明,mod 与游戏同在一个 JVM 中以完整权限运行(第 3 节)。扫描器是运行前唯一的静态检查。
- **噪声大**:`MethodHandles`、`Class.forName`、反射、javassist 多数来自 Java 语言机制或捆绑库,必须降级或不报(第 6 节)。真正有区分度的信号集中在几十个条目里。

## 2. 数据概况

| 项目 | 数量 |
| --- | --- |
| 工坊条目 | 966;957 个含 jar,9 个只有图片、音频或 JSON |
| jar | 970,全部是有效 zip;加密条目 0、不安全条目名 0、符号链接条目 0、压缩比异常 0 |
| 不同 jar 的 SHA-256 | 966(4 组重复,第 5 节) |
| jar 内 `.class` | 233,370,解析失败 0 |
| jar 外散落的 `.class` | 7 个,位于 3 个条目(3013499111、3507627229、3740339586) |
| 含 `.py` 的条目 | 4:3741569453、3842274514、3814773843、3827763336 |
| 含 `.pyc` / `.pyi` / `.pyd` 的条目 | `.pyc` 1 个条目(3741569453,804 个);`.pyi` 2 个条目;`.pyd` 4 个条目(共 318 个) |
| 文件夹内原生二进制的条目 | 5(见下表,合计 569 个文件) |
| jar 内捆绑原生库 | 28 个 jar:`.so` 73、`.dll` 50、`.dylib` 11、`.exe` 6、`.jnilib` 6 |
| jar 内捆绑 `.py` | 13 个 jar,全部为资源脚本(第 4.3 节) |
| 嵌套 jar | 36 个 jar,共 73 个嵌套条目 |
| 非媒体资源超过 4 MB | 95 个条目(未做熵检测) |
| 高熵非媒体资源 | 62 个 jar 中有(多为未知格式的 `.rar`、数据文件等,未逐一核实) |

**含 Python 或原生二进制的条目**

| 条目 | 文件数 / 大小 | 内容 |
| --- | --- | --- |
| 3741569453 Spire Assist Overlay | 8,309 / 620 MB | 嵌入 CPython 运行时(`python/` 下有 `python.exe`、`python3.dll`、225 个 `.pyd`、804 个 `.pyc`、4,291 个 `.py`),另含 2,008 个反编译的 STS Java 源码作为参考,以及 `bin/run_daemon.bat` |
| 3842274514 Spire Bot | 3,309 / 358 MB | 两套 Python 3.12 运行时(`runtime/win/python/python.exe`、`runtime/mac/python/bin/python3`),含 `.so` 24、`.dylib` 7、`.dll` 12、`.pyd` 42、`.py` 1,951。83 个 `.enc` 文件实为 Tcl 字符编码表,不是加密文件 |
| 3814773843 STS1CombatSolver | 87 / 91.5 MB | `.pyd` 26、`.py` 19、`.dll` 15、`.exe` 2、`.zip` 2 |
| 3827763336 SpireAICompanion | 101 / 33.2 MB | `.pyd` 25、`.py` 20、`.dll` 10、`.exe` 2 |
| 2798024345 IsaacAnimationEditor | 2 / 11.4 MB | 独立的 Windows 可执行文件(非 Python) |

**为什么有 Python**:

- 3741569453 的 `SpireAssistOverlay` 与 3842274514 的 `BridgeProcess`、3827763336 的 `SolverClient`、3814773843 的 `BackendClient` 都通过 `ProcessBuilder` 启动捆绑的解释器(或配置路径下的解释器),并把包内的脚本作为参数(`launch.py`、`overlay/backend.py`)。这是捆绑解释器执行包内代码的能力。
- 13 个 jar 内的 `.py` 是资源或本地化脚本(如 `makeLocalizationsEven.py`、`file_copier.py`、`copyScript.py`、`genUI.py`),这些 jar 的类里没有 `ProcessBuilder` 或 `Runtime.exec` 引用。

## 3. 游戏自身的加载器与权限事实(来自本机游戏文件)

游戏目录 `~/.local/share/Steam/steamapps/common/SlayTheSpire/` 中有 `desktop-1.0.jar`(游戏本体,348 MB)、`mts-launcher.jar`、`mod-uploader.jar`、`config.json`(classPath 为 `desktop-1.0.jar`,mainClass 为 `DesktopLauncher`,`-Xmx1G`)。

- **加载器是 ModTheSpire**,由工坊条目 1605060445 提供。`mts-launcher.jar` 的 `MtsFinder` 检查它是否已安装,未安装时提示 "ModTheSpire is not installed. Are you sure you're subscribed?" 并给出 `id=1605060445`。`Main` 用 `ProcessBuilder` 启动 `ModTheSpire.jar`(字符串 "The ModTheSpire process was not launched with" 可见)。`MtsFinder` 会写 `steam_appid.txt`。
- **没有沙箱**:游戏的 `desktop-1.0.jar`、`mts-launcher.jar`、`mod-uploader.jar` 都没有引用 `SecurityManager`、`Policy` 或 `AccessController` 来设定 mod 权限。`desktop-1.0.jar` 中仅有的 4 个相关类(`LoaderUtil`、`PrivateSecurityManagerStackTraceUtil`、`slf4j` 的 `ClassContextSecurityManager`)来自捆绑的 log4j 与 slf4j 日志库。
- **没有权限声明**:967 个 `ModTheSpire.json` 中出现的字段为 `name`、`modid`、`description`、`version`、`author_list`、`dependencies`(888)、`sts_version`、`mainClass`(1)。没有任何 permission 类字段。46 个根目录 JSON 无法解析;47 个 jar 只有 `name` 没有 `modid`;3 个 jar 没有此类文件。
- **因此 `gameVerdict` 不适用**,扫描器只能给出 `severity`(与 `duckov` 相同的情况)。
- **ModTheSpire 提供的 API 能力**(只计条目数,按 jar 内的成员引用统计,未区分是否为库代码):
  - 读取其他 mod 的信息:`Loader.MODINFOS` 207 个条目、`ModInfo.jarURL` 173、`Loader.isModLoaded` 137、`Loader.getClassPool` 26。
  - 读写游戏存档:`SaveAndContinue.save` 12、`SaveAndContinue.deleteSave` 10、`SaveHelper.saveIfAppropriate` 19、`SaveHelper.preserveCorruptFile` 12;读取 `SaveFile` 成员 83。
  - LibGDX 文件句柄:`Gdx.files` 708、`Files.internal` 684、`Files.local` 61、`Files.absolute` 19、`Files.external` 3。
- **游戏 mod-uploader 工具**:字符串显示它会创建工坊条目并提交更新(成员名未逐一核实)。它不属于 mod 本身。

## 4. 代码能力(常量池)

### 4.1 方法

- 规则只看类引用、成员引用(`owner.name`)与字符串常量。常量池不包含方法所在位置或字节码偏移,因此没有 IL 偏移的等价物,只能报告类文件名与匹配的 API。
- "非共享库" 判定有两条:(a) 包前缀属于已知第三方列表(`kotlin/`、`okhttp3/`、`com/google/gson/`、`javassist/`、`org/java_websocket/`、`com/sun/jna/`、`io/netty/`、`com/badlogic/gdx/`、`com/esotericsoftware/spine38`、`org/objenesis/` 等),或路径含 `shaded/`、`shadow/` 段;(b) 类字节与其他至少 3 个条目中的同名类逐字节相同。两条都不满足才计为 "own-code"。这是启发式。`ypp-rpc` 这种 fat jar 中的 Spring、Elasticsearch、Kafka 类没有逐一识别,所以 own-code 数是上界。

### 4.2 能力汇总(own-code 条目数 / 命中数)

| 规则 | 类别 | 条目 | 命中 | 主要 API 与例子 |
| --- | --- | --- | --- | --- |
| JV-PROC-001 | process | **22** | 35 | `ProcessBuilder` 33、`Runtime.exec` 2。例:1605060445(loader 本体)、3741569453、3842274514、3827763336、3814773843、3810831619、3839053516、3845185365 |
| JV-PROC-002 | process | 18 | 27 | `java/lang/Process`(通常与 001 同现) |
| JV-NET-001 | network | **13** | 78 | `java/net/Socket` 43、`ServerSocket` 13、netty 10。例:3338653644、2384072973、3079461091、3810831619 |
| JV-NET-002 | network | **100** | 362 | `java/net/URL` 269(包含资源加载的 URL,噪声大)、`javax/net/ssl` 47、`HttpURLConnection` 18 |
| JV-NET-003 | network | 60 | 130 | 硬编码 http(s) 字符串;主机见下表 |
| JV-DYN-001 | dynamic-code | **10** | 21 | `URLClassLoader` 20、`defineClass` 1。例:1605060445、1605833019、3013499111、3839053516、3841766487 |
| JV-DYN-004 | dynamic-code | 2 | 5 | `javax/script`(其中 3338653644 是 Spring 库) |
| JV-DYN-002 | dynamic-code | 143 | 502 | `Class.forName`(不单独报) |
| JV-DYN-003 | reflection | 498 | 3,573 | `setAccessible`、`Method.invoke`、`Field.set`(不单独报) |
| JV-DYN-005 | dynamic-code | 301 | 2,929 | `javassist/`(ModTheSpire 依赖,应 reportAs 库) |
| JV-DYN-006 | dynamic-code | 698 | 13,398 | `java/lang/invoke/MethodHandles`(lambda 引导方法,误报源,不报) |
| JV-NAT-001 | native | 6 | 10 | `System.load` 7、`loadLibrary` 3。例:1605833019(BaseMod 内 imgui 原生库)、2395241968(Discord 原生库)、2788071529、3637498963(SQLite)、3789676574(ONNX)、3813521891 |
| JV-NAT-002 | native | 5 | 16 | JNA:3642677857、3680514339、3779068246、3825892855、3830077500 |
| JV-NAT-003 | native | 4 | 6 | `sun/misc/Unsafe`:1605833019、3338653644、3758137258、3819044265 |
| JV-FILE-001 | files | **49** | 259 | `File.delete` 119、`Files.move` 48、`Files.deleteIfExists` 47。最高:3839053516(`File.delete` 39)、3841766487、3830077500(18)、3845185365 |
| JV-FILE-002 | files | 169 | 1,439 | `java/io/File`、`Files`、`Path`(仅计数,不单独报) |
| JV-FILE-003 | files | 39 | 78 | 字符串:`user.home` 38、盘符绝对路径 20、`/home` 等 5、`%APPDATA%` 4、`../` 1 |
| JV-FILE-004 | files | 20 | 27 | LibGDX `Files.absolute` 24、`Files.external` 3 |
| JV-STEAM-001 | steam | 28 | 107 | `steamworks4j` 读取 |
| JV-STEAM-002 | steam-write | **2** | 4 | 3830077500:`createItem`、`submitItemUpdate`(发布);3013499111:`subscribeItem`、`unsubscribeItem`(订阅变更) |
| JV-INPUT-001 | input-capture | 13 | 29 | `getSystemClipboard` 14、`datatransfer/Clipboard` 14、`java/awt/Robot` 1 |
| JV-INJ-001 | injection | 2 | 13 | `java/lang/instrument`:3338653644(库内 AspectJ 织入)、3693843406 |
| JV-ANTI-001 | anti-analysis | 6 | 24 | 仅 `ManagementFactory`(3338653644、3779068246、3810831619、3839053516、3841766487、3842274514);未见 jdwp、agentlib 等字符串 |
| JV-RECON-001 | recon | 45 | 105 | `user.name`、`user.home`、`os.name`、`getenv`、`getLocalHost` |
| JV-CRED-001 | credential-access | 0 | 0 | 没有浏览器或钱包存储路径字符串 |
| JV-EXFIL-001 | exfiltration | 1 | 2 | 3845185365 含 `pastebin.com` 字符串,上下文未核实 |
| JV-PERSIST-001 | persistence | 1 | 1 | 3741569453 的 `autostart` 来自 `spireassist.autoStartDaemon`,这是游戏内守护进程,不是操作系统级自启动 |
| JV-SAVE-001 | game-data | 141 | 354 | 引用 `saveAndContinue` 包(多为读取或只读扩展) |
| JV-LOADER-001 | loader-internals | 301 | 1,253 | 引用 ModTheSpire `Loader`/`ModInfo`,是正常依赖,不报 |
| JV-THREAD-001 | threads | 74 | 190 | `Thread.start`、`Executors`,仅计数 |

**主机(JV-NET-003)**:`api.openai.com`(3827763336、3660416549、3739446860)、`generativelanguage.googleapis.com`(3660416549)、`api.anthropic.com`(3739446860)、`steamcommunity.com`(3830077500、3013499111)、`discord.com`(2384072973)、`api.github.com`、`raw.githubusercontent.com`(3013499111)、`www.ghproxy.cn`(3637498963)、`127.0.0.1`/`localhost`(3741569453、3720354290 的 AnkiConnect 端口 8765、3338653644)。

### 4.3 Python 与其他捆绑物

- 捆绑解释器的 4 个条目:见第 2 节。ProcessBuilder 引用在 3741569453、3842274514、3827763336、3814773843 中均可见。
- jar 内 `.py`:13 个 jar,无一个含进程启动引用。归类为"开发期资源脚本残留",不是可执行负载。
- 捆绑的可执行文件(jar 内):`ThePackmaster.jar`、`togawasakikomod.jar`、`oceanabby.jar`(`fixalpha.exe`)、`thePenance.jar`(`SpineSkeletonDataConverter.exe`)、`BattleAudio.jar` 与 `BattleAudio-2.0.0.jar`(`ffmpeg.exe`)。未核实用途。
- BaseMod(1605833019)的 jar 内捆绑了 imgui-java 的原生库(`dll`、`so`、`dylib`)。

## 5. 库与复制件

| 文件 | SHA-256 | 说明 |
| --- | --- | --- |
| 1605060445 `ModTheSpire.jar` | `541b5e8a875d2a404a5a6d54f4a6f814284b0cf71acb9245239d9c5ef50ea604` | ModTheSpire 本体(Steam 工坊条目),1,013 个类,10,252,951 字节,内含 4 个嵌套 jar |
| 1605833019 `BaseMod.jar` | `c3353c10e64c621b723e9fd7d0502dfa796f828b101b68513594a5f5ef83fbaf` | BaseMod 5.56.0,1,257 个类,7,659,408 字节,内含原生 imgui 库 |
| 游戏自带 `mts-launcher.jar` | `6d3a6355ccd16a17102fcbfb95745d799e63d66f8aee089a4505e7ccf35e53fd` | 游戏启动器(不是 mod) |
| 3658571962 内的 `mts-launcher.jar` | `18d0ee5de963e8fa…`(前 16 位) | 与游戏自带的不同构建 |
| 3658571962、3827582848、3842263656、3013499111 内的 `ModTheSpire.jar` / `data/ModTheSpire.jar` | `27a5a343…`、`6dae9e8d…`、`a7a055ac…`、`86556e45…`(前 16 位) | 捆绑了 ModTheSpire 的 mod;与 1605060445 的字节都不同,是另外 4 个构建(1,045 至 1,403 个类)。3013499111 还包含 `patcher.jar` 与游戏启动器类 |

- **整 jar 重复**:4 组同 SHA-256,共 8 个 jar。
  - `1696570507` 内 `ChallengeTheSpire.jar` 与 `beta/ChallengeTheSpire.jar`(同一条目内)。
  - `YiXianPaiShared.jar`(3670791940、3670796825)。
  - `YJJ.jar`(3717219583、3734502288)。
  - `CyanrainEnchantments.jar`(3835380177、3836107913)。
  - 没有一组是库。
- **逐类重复(至少 3 个条目逐字节相同)**:36 个包组,例如 `basicmod` 模板(12 个条目,115 个类)、`com/esotericsoftware/spine38`(8 个条目,686 个类)、LibGDX `gdx` 包(8 个条目)、`javassist`(5 个条目,2,010 个类)、`com/google/gson`(5 个条目,910 个类)、`org/apache/commons`(5 个条目)。
- **双生的 solver jar**:3839053516 `sts1-engine-solver.jar` 与 3841766487 `spire-pilot.jar` 有 541 个相同的类名,但没有一个类字节相同。它们是同一代码的两个构建。

## 6. 误报源

1. **`java/lang/invoke/MethodHandles`**:698 个条目。这是 Java lambda 的引导方法引用,不是动态代码。不报。
2. **反射**(`setAccessible`、`Method.invoke`、`Field.set`):498 个条目。Gson、Jackson、Spring、ModTheSpire 补丁类都会用到。只在指向游戏或加载器内部类时报告。
3. **`Class.forName`**:143 个条目。库的启动代码。不单独报。
4. **javassist**:301 个条目。ModTheSpire 的依赖,应标记为库(`reportAs`)。
5. **`java/net/URL`**:269 处命中。大量是资源加载,不是网络连接。
6. **kotlin 标准库**:6 个条目捆绑了 `kotlin/`。`kotlin/io/FilesKt__UtilsKt` 会让 `File.delete` 命中。应按包排除。
7. **共享的通用包名**:`relics`、`cards`、`powers`、`patches`、`actions` 等出现在 30 多个条目中,但字节不同,是各 mod 自己的代码,不是库。不能用包名做白名单。
8. **`autostart` 字符串**:3741569453 的守护进程命名,不是操作系统自启动。
9. **`ModInfo.jarURL`**:常用于读取自己的 jar 路径。无法仅凭常量池区分"读自己"与"读别人"。

## 7. 最先看的 10 个条目

排序依据:同时含有(a)进程启动或捆绑解释器、(b)网络出口或工坊写入、(c)动态或原生加载、(d)对其他 mod 或其他应用数据的读取。以下是"能做"的证据,不是恶意判断。

| # | 条目 | 名称(modid) | 常量池与文件证据 | 未核实 |
| --- | --- | --- | --- | --- |
| 1 | 3741569453 | Spire Assist Overlay(spireassist)0.1.0 | 嵌入 CPython 整包(8,309 个文件,620 MB);`SpireAssistOverlay` 与 `CommunicationMod` 类含 `ProcessBuilder`;守护进程自启动(`spireassist.autoStartDaemon`);含 `bin/run_daemon.bat` 与 2,008 个反编译的游戏 Java 源文件 | 未读 `run_daemon.bat`;未运行 |
| 2 | 3842274514 | Spire Bot(spirebot)0.4.0 | 两套 Python 3.12 运行时(win 与 mac,3,309 个文件,358 MB);`BridgeProcess` 启动 `launch.py`;无外部主机字符串 | 未读 `launch.py` |
| 3 | 3827763336 | Spire AI Companion(SpireAICompanion)2.6.1 | `SolverClient` 用 `ProcessBuilder` 启动 `python/python.exe overlay/backend.py`;含 `api.openai.com` 与 `gpt-4o-mini` 配置 | 未核实发送的内容 |
| 4 | 3814773843 | STS1 Combat Solver(sts1solver)1.0.1 | `BackendRuntime` 读取用户配置的 python 路径,并含 `wsl.exe`、`bash`、`PYTHONHOME` 字符串;`ProcessBuilder` 3 处;26 个 `.pyd`;路径线索 `AppData` 与绝对路径正则 | 未核实启动参数 |
| 5 | 3810831619 | 自动打牌AI(AutoPlayAI)1.7.9 | `ProcessBuilder` 5 处;字符串中有 PowerShell 脚本,调用 `Get-CimInstance Win32_Process` 读取 java 进程的命令行,并含 `ShowWindow`;`ManagementFactory` 6 处;javassist 运行时补丁 8 处 | 未读完整 PowerShell 脚本 |
| 6 | 3660416549 | WhispersTheSpire(whispersthespire)0.1.2 | 把游戏快照发往 `api.openai.com` 与 `generativelanguage.googleapis.com`;`OpenAICompatClient` 用 `ProcessBuilder` 调用 `curl.exe`;自定义 TLS `SocketFactory` | 未核实请求体 |
| 7 | 3739446860 | AI Assist(aiassist)1.0.0 | 连接 `api.anthropic.com`、`api.openai.com`;`GameStateSerializer` 用反射序列化游戏状态;含 shaded okhttp,原始 socket 11 处 | 未核实 |
| 8 | 3830077500 | BattleAudio 2.0.0(battleaudio) | **唯一**调用 `SteamUGC.createItem` 与 `submitItemUpdate` 的条目(可在用户账号下发布工坊物品);`AudioLibrary` 删除或移动文件 18 处;`ProcessBuilder` 1 处;捆绑 `ffmpeg.exe`;JNA;字符串 `../` | 未核实 ffmpeg 的参数与删除目标 |
| 9 | 3013499111 | Mod the Spire Patcher(ModTheSpirePlusPlusPatcher)与 MTS 副本 | `JarPatcher` 用 zip `FileSystems` 和 `Files` 读写 jar(写入目标未核实);`SteamUGC.subscribeItem`、`unsubscribeItem`;`URLClassLoader`;`ProcessBuilder`;剪贴板;多处 http(s) | 未核实改写的目标 |
| 10 | 3839053516 与 3841766487(sts1-engine-solver 1.0.25、spire-pilot 1.8.0) | 两个构建,42 个类 | `File.delete` 39 处;类 `JarScan` 引用 `URLClassLoader`;`StaticSweep`、`ModStatics`、`LeakCheck` 引用 `Class.forName`(约 20 处)与反射(扫描对象仅从类名推断,未核实);`PlanClipboard` 读取剪贴板;`BugReport` 用 `ProcessBuilder` 启动 `explorer.exe`;字符串 `user.home`、`APPDATA` | 未核实删除的目标与反射扫描的对象 |

**候补(未进前 10)**:

- 3338653644 `rpc-mod`(STS Service Framework 0.1.5):一个 Spring、Elasticsearch、Kafka 的 fat jar,含 AspectJ 织入(`java/lang/instrument`)与 socket 服务。外部主机字符串只有 `127.0.0.1`。大部分命中来自库,未逐一归因。
- 2384072973 与 3719905873 `TogetherInSpire`:socket 服务端与客户端、Discord 原生库、剪贴板读取、javassist。
- 3637498963 `WordSpire`:读取 Anki 的 `collection.anki21` 数据库;`Runtime.exec` 2 处;`System.load` SQLite;从 `www.ghproxy.cn` 下载。
- 3779068246 `NoMouseOnlyGamepad`:JNA 访问 HID 设备,另有 `ProcessBuilder`。
- 3642677857 `MacOSMenuBarFix`:捆绑 JNA(1,409 个类)与 `System.loadLibrary`。

## 8. 可行性结论

### 8.1 判定

**值得做**,但是新格式的引擎,规模中等。理由:

1. 信号是真实的:22 个条目有进程启动,13 个有原始 socket,100 个有 HTTP 客户端,10 个能加载外部类,2 个能改动 Steam 工坊状态,5 个条目在文件夹内捆绑了原生二进制或解释器。
2. 游戏没有任何运行前的权限门槛,扫描器是唯一的静态检查。
3. 没有库归因就不可用:常见库会让报告被反射、`MethodHandles` 与 javassist 淹没。归因需要包前缀列表加逐类哈希。
4. 捆绑的 Python 与原生二进制应作为"载荷清单"处理:记录数量、大小、哈希与是否存在解释器,不做反编译。现有 `SD-PAYLOAD` 与 `SD-OBFUSC-007` 是对应的类比。

### 8.2 规则草案

风格与 `docs/rules.md` 中的规则族一致。类别沿用现有名称,ID 使用 `SD-JVM-` 前缀。默认严重度以 `notice`、`warning`、`critical` 表示。`gameVerdict` 对本游戏不适用。

| 规则 | 类别 | 默认 | 匹配 | 说明 |
| --- | --- | --- | --- | --- |
| SD-JVM-PROCESS-001 | process | warning | `ProcessBuilder`、`Runtime.exec` 成员引用 | 库类排除 |
| SD-JVM-PROCESS-002 | process | notice | `java/lang/Process`、`ProcessHandle` 类引用 | 通常与 001 同现 |
| SD-JVM-PROCESS-003 | process | warning | 字符串 `powershell`、`cmd`、`wsl`、`bash`、`curl`、`Win32_Process` | 与 001 同类时才提升 |
| SD-JVM-FILE-001 | files | warning | `File.delete`、`deleteOnExit`、`renameTo`、`Files.delete`、`move`、`deleteIfExists` | |
| SD-JVM-FILE-002 | files | notice | 文件类的类引用 | 仅计数 |
| SD-JVM-FILE-003 | files | warning | 字符串:盘符绝对路径、`/home`、`../`、`%APPDATA%`、`user.home`、`Desktop`、`.ssh` | 只是线索,不能证明在 mod 目录外 |
| SD-JVM-FILE-004 | files | notice | LibGDX `Files.absolute`、`Files.external` | |
| SD-JVM-NET-001 | network | warning | `Socket`、`ServerSocket`、`DatagramSocket`、`SocketChannel`、netty、websocket | |
| SD-JVM-NET-002 | network | notice | `URL`、`URLConnection`、`HttpURLConnection`、`HttpClient`、okhttp、Apache HTTP | 资源 URL 也会命中 |
| SD-JVM-NET-003 | network | notice | 硬编码 http(s) 主机(记录主机) | webhook、粘贴站、匿名文件站提升为 warning |
| SD-JVM-DYN-001 | dynamic-code | warning | `URLClassLoader`、`ClassLoader.defineClass`、`MethodHandles.Lookup.defineClass` | 不报 `MethodHandles` 类本身 |
| SD-JVM-DYN-002 | dynamic-code | warning | `javax/script` 引擎 | |
| SD-JVM-DYN-003 | dynamic-code | notice | javassist、ASM、ByteBuddy | 库内的应 `reportAs` 库 |
| SD-JVM-NATIVE-001 | native | warning | `System.load`、`loadLibrary`、`Runtime.load`、`loadLibrary` | |
| SD-JVM-NATIVE-002 | native | warning | JNA、`java.lang.foreign`、bytedeco | |
| SD-JVM-NATIVE-003 | native | warning | `sun.misc.Unsafe`、`jdk.internal.misc.Unsafe` | 库内的应 `reportAs` 库 |
| SD-JVM-PAYLOAD-001 | payload | warning | jar 内或目录内的 `.dll`、`.so`、`.dylib`、`.jnilib`、`.exe` | 与 `SD-PAYLOAD-001/002` 的方式相同 |
| SD-JVM-PAYLOAD-002 | payload | warning | 捆绑解释器:`python.exe`、`python3`、`libpython`,或 `Lib/` 标准库目录 | 报告大小与文件数 |
| SD-JVM-PAYLOAD-003 | payload | notice | `.py`、`.pyc`、`.pyi` 脚本 | jar 内的资源脚本与独立脚本分开计 |
| SD-JVM-STEAM-001 | steam | notice | `steamworks4j` 读取 | |
| SD-JVM-STEAM-002 | steam-write | warning | `SteamUGC.createItem`、`submitItemUpdate`、`deleteItem` | 订阅类另计 notice |
| SD-JVM-GAMEDATA-001 | game-data | warning | `SaveAndContinue.save`、`deleteSave`、`SaveHelper.preserveCorruptFile`、`saveIfAppropriate` | 写游戏存档 |
| SD-JVM-GAMEDATA-002 | game-data | notice | 存档读取、`SaveFile` 字段读取 | |
| SD-JVM-LOADER-001 | loader-internals | notice | `Loader.MODINFOS`、`ModInfo.jarURL`、`Loader.getClassPool` | "读取其他 mod" 的线索 |
| SD-JVM-INJECT-001 | injection | warning | `java.lang.instrument`、`com.sun.tools.attach` | 库内的 AspectJ 需 `reportAs` |
| SD-JVM-INPUT-001 | input-capture | warning | AWT `Robot`、系统剪贴板、全局键鼠钩子库 | |
| SD-JVM-REFLECT-001 | reflection-external | notice | `setAccessible`、`Field.set`、`Method.invoke` 指向游戏或加载器类 | 不单独报 |
| SD-JVM-ANTI-001 | anti-analysis | notice | `ManagementFactory`;字符串 `jdwp`、`agentlib`、虚拟机与分析工具名称 | |
| SD-JVM-RECON-001 | recon | notice | `user.name`、`user.home`、`os.name`、`getenv`、`getLocalHost`、`NetworkInterface` | |
| SD-JVM-CRED-001 | credential-access | warning | 与 `SD-CRED-001` 相同的浏览器、钱包字符串 | 本语料 0 |
| SD-JVM-EXFIL-001 | exfiltration | warning | 与 `SD-EXFIL-001` 相同的 webhook、bot、匿名站字符串 | 本语料 1 |
| SD-JVM-PERSIST-001 | persistence | warning | 与 `SD-PERSIST-001` 相同的字符串 | 本语料 1(守护进程名,非 OS 持久化) |
| SD-JVM-OBFUSC-001 | obfuscation | notice | 混淆器标记(Allatori、ZKM、Zelix 等);单字母类名占比 ≥25% 且 ≥10 个类 | 本语料 0 |
| SD-JVM-OBFUSC-002 | obfuscation | notice | 非媒体、非已知格式资源 >512 B 且熵 >7.5 | 本语料 62 个 jar,需要收紧格式白名单后再定阈值 |
| SD-JVM-ZIP-001 | structure | warning | 不安全条目名(绝对路径、`..`、反斜杠)、加密条目、符号链接条目、压缩比异常 | 本语料 0 |

### 8.3 规模估计

- 依据:本研究的 Python 原型约 320 行(常量池解析约 90 行,规则与 zip 分析约 230 行)。它能跑通全部 970 个 jar。
- C# 版本估计:类文件常量池读取约 250 行;zip 与路径校验约 150 行;规则包(约 33 条,JSON)与匹配器约 250 行;捆绑载荷清单(解释器、原生文件)约 150 行;宿主与 wire 格式改动约 100 行;测试约 400 行(测试中生成合成的 `.class` 字节,不使用真实 mod)。
- **合计约 1,000 至 1,600 行 C#(含测试)**。这是估计,不是测量,误差约 ±40%。

### 8.4 白名单(SHA-256 白名单)是否适用

- **基本不适用**。扫描器的白名单按整个文件的 SHA-256 匹配。本语料中整 jar 相同的只有 4 组,且都不是库。库以 fat jar 的形式嵌入,字节各不相同。
- **候选**(需要先核实来源):
  - `ModTheSpire.jar`(1605060445):`541b5e8a875d2a404a5a6d54f4a6f814284b0cf71acb9245239d9c5ef50ea604`。来源只能是 Steam 工坊条目 1605060445,不是 NuGet 或 GitHub release 那样的可核实来源,与白名单 `origin` 的要求不完全相符。需要找到 ModTheSpire 的 GitHub release 作为 origin;本研究未核实。
  - `BaseMod.jar`(1605833019):`c3353c10e64c621b723e9fd7d0502dfa796f828b101b68513594a5f5ef83fbaf`。同样的来源问题。它的原生 imgui 库在 jar 内,整 jar 白名单会一并覆盖。
  - 其他 4 个 ModTheSpire 构建(`27a5a343…`、`6dae9e8d…`、`a7a055ac…`、`86556e45…`)各自需要独立的 origin,性价比低。
  - 游戏自带 `mts-launcher.jar`(`6d3a6355…`)是游戏文件,不是 mod,如果扫描游戏目录则以游戏安装为 origin。
- 结论:白名单最多 2 个条目,且依赖 origin 核实。它解决不了库噪声问题。库噪声要靠第 5 节的包前缀与逐类哈希,那是另一个单元(类级白名单),不在现有设计中。

### 8.5 未核实的事项

- 没有运行任何代码。"能做" 的判断全部来自常量池与字符串。
- 常量池不含方法位置。ProcessBuilder 的参数、删除的目标、`JarPatcher` 写入的目标、`StaticSweep` 扫描的对象均未解析。
- 库归因是启发式。fat jar(如 `ypp-rpc`)未逐一归因,own-code 数是上界。
- 没有反编译任何 `.class`,也没有读取 `.py`、`.pyc` 的内容(只统计了文件名)。`run_daemon.bat`、`launch.py`、PowerShell 脚本未读。
- `pastebin.com` 字符串(3845185365)的上下文未核实。
- 没有访问网络,没有获取工坊条目的标题、作者或更新时间。仓库 `Steam-Workshop-Data` 中没有 646570 的本地标题表,名称来自 `ModTheSpire.json`。
- 46 个根 JSON 无法解析;47 个 jar 只有 `name` 没有 `modid`;3 个 jar 没有此类文件。
- 95 个超大条目(>16 MB 的类或 >4 MB 的非媒体资源)未做类分析,非媒体资源也未做熵检测。
- 7 个 jar 外的 `.class`(3 个条目)已用同样的规则分析。
- 对 `.dll`、`.so`、`.pyd`、`.exe`:仅统计与 SHA-256,未解析或扫描;其中 32 个哈希在多个条目间重复(最多 3 个条目)。

## 9. 结论的依据

- 工坊目录统计、jar 解析与逐类哈希的脚本位于会话草稿目录,未提交到仓库。
- 游戏文件(`mts-launcher.jar`、`desktop-1.0.jar`、`mod-uploader.jar`、`config.json`、`README.md`)只读,未运行。
