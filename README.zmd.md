# Il2CppDumper — 终末地（Endfield / ZMD）PC 定制版

> 上游基线：[Perfare/Il2CppDumper](https://github.com/Perfare/Il2CppDumper) `v6.7.46`（遵循原仓库 LICENSE）。
> 本仓库 `endfield` 分支为《明日方舟：终末地》PC 版（Unity `2021.3.34f5` 鹰角定制分支，IL2CPP metadata `v29`）定制。
> 本分支在此之前的旧历史已完整备份在远端分支 **`backup/endfield-20261213`**。

针对样本实测版本：`prod_obt1.7.2-11793826-1-Release_v1d72`（OBT `1.7.2`，PE `GameAssembly.dll` ImageBase `0x180000000`）。

---

## 1. 为什么原版 Il2CppDumper 跑不动这个样本

这个样本在磁盘上的**代码段和 metadata 都没有整体加密**（不需要运行时 dump 内存重建），但存在三处差异会让原版 Il2CppDumper v6.7.46 失败：

1. **自定义 IL2CPP v29 元数据结构体布局**：
   - `Il2CppGlobalMetadataHeader`：本样本是 **33 对** `(offset, size)`（表头物理长度 `272` 字节），官方 v29 是 **31 对**（`256` 字节）。第 `0~30` 对顺序与官方完全一致，多出的 `pair 31`、`pair 32` 是末尾扩展表。
   - `Il2CppTypeDefinition`：本样本每项 **92 字节**，官方 v29 是 **88 字节**——在偏移 **`+64`** 处（8 个 `start` 索引之后、8 个 `ushort` count 之前）多插了一个 4 字节 `int32` 字段，导致后面的 `method_count`、`field_count`、`bitfield`、`token` 整体后移 4 字节（`token` 在 `+88` 而非 `+84`）。
   - 其他核心表（`MethodDef` 32B、`FieldDef` 12B、`PropertyDef` 20B、`ImageDef` 40B、`AssemblyDef` 64B、`EventDef` 24B、`attributeDataRange` 8B 等）均与官方 v29 一致。
2. **原版自动注册表搜索 + `29.1` 启发式误判**：
   - 本样本 `genericMethodPointersCount` 真实值为 **547,584**，超过 Il2CppDumper `AutoPlusInit` 写死的阈值 `0x50000`（327,680），触发源码里 `Version == 29` 的启发式分支把版本强改成 **`29.1`** 并将 `CodeRegistration` 地址硬减 **16 字节**（从真实 `0x18C6A0B90` 错减到 `0x18C6A0B80`）。
   - 同时自动特征码扫描找不到 `MetadataRegistration`（返回 `0`）。
3. **原版的 `PELoader.Load` 回退有副作用且会失败**：
   - 搜索失败后原版会调用 `PELoader.Load` -> Win32 **`LoadLibrary(GameAssembly.dll)`** 试图从内存映射读镜像：
     - 由于依赖 DLL（如 `baselib.dll`）不在 Dumper 进程搜索路径下，直接报 **`Win32Exception (126): 找不到指定的模块`**；
     - 即便补 `PATH` 让它加载成功，`LoadLibrary` 也会执行目标模块的 **DllMain**（对游戏主模块来说不安全也不必要）。

---

## 2. 本 fork 的定制化修改

### `Il2CppDumper/Program.cs`
- **新增非交互 5 参数模式**：
  ```
  Il2CppDumper.exe <executable-file> <global-metadata> <output-directory> <codeRegistrationHex> <metadataRegistrationHex>
  ```
  - 第 4、5 参数为十六进制虚拟地址（VA，含 ImageBase；支持带或不带 `0x` 前缀）。
  - 输出目录不存在时自动创建。
- **手动指定注册表地址时**：
  - 跳过 `PlusSearch` / `Search` / `SymbolSearch`；
  - 保留 metadata 原始版本（`Version` 维持 `metadata.Version`，即 `29`，不触发 `29.1` 减 16 字节误判）；
  - 直接调用 `il2Cpp.Init(codeRegistration, metadataRegistration)` 读取 `codeGenModules` 等方法指针表。
- **彻底移除 `PELoader.Load` 回退**：自动搜索失败且未给手动地址时直接报错退出，不再调用 `LoadLibrary` 加载目标二进制。
- 完善 `-h` / `--help` 帮助信息。
- 不带参数时在 Windows 下仍保留原版图形文件选择对话框（兼容双击使用习惯）。

### `Il2CppDumper/Il2CppDumper.csproj` 与 `config.json`
- 目标框架调整为 **`net9.0`**（方便直接用新版 .NET 9 SDK 编译；如果你的环境是 .NET 6/7/8，可自行改回 `<TargetFramework>net8.0</TargetFramework>` 等）。
- `config.json` 默认 `RequireAnyKey: false`（跑完不卡在 `Console.ReadKey`，适合批处理和自动化调用）。

### 配套工具 `ZmdTools/`
- **`zmd_metadata_restore.py`**（纯 Python 标准库，零第三方依赖）：
  - 一把梭还原 metadata：自动识别表头与 `TypeDef`/`MethodDef`/`FieldDef` 表（不写死表偏移，按 token 高字节 `0x02/0x06/0x04` + 字符串池严格起始边界识别），自动找到自定义 `TypeDef` 里的 `method_count` / `field_count` 列并强制断言其总和与 `MethodDef`/`FieldDef` 表行数一致后才写盘。
  - 幂等自适应：输入若已是官方标准 v29 布局（88B TypeDef），直接复制副本不重复重排。
  - **`--dumper` 全链路模式**：自动在 `GameAssembly.dll` 里用结构指纹定位真实的 `CodeRegistration`（校验全部模块 `methodPointerCount` 总和 == `MethodDef` 行数）和 `MetadataRegistration`（校验 `fieldOffsetsCount == typeDefinitionsSizesCount == TypeDef` 行数 + `Il2CppType.type` 字节范围），调用本仓库编译出的 Il2CppDumper 完成导出，再自动生成 TVM 过滤清单。
  - **安全保护**：原文件全程只读并在运行前后比对 SHA256；**拒绝将输出目录设在游戏目录内**（防止触发游戏文件扫描或覆盖原文件）。
- **`zmd_metadata_restore.bat`**：Windows 一键启动器（纯 ASCII 兼容任何 cmd 代码页，参数透传给 Python 脚本）。
- **`build_zmd.ps1`**：一键编译本仓库 Il2CppDumper 到 `<仓库根>/build_out/`（可选 `-NuGetProxy` 参数用于 NuGet 拉包代理）。

---

## 3. 快速开始

### 环境要求
- 编译：** .NET SDK 9.0+ **（NuGet 拉 `Mono.Cecil 0.11.4`，如拉包慢可在编译时指定 `-NuGetProxy http://127.0.0.1:7890`）。
- 运行一键脚本：**Python 3.8+**（只用标准库）。

### 第 1 步：编译 Il2CppDumper
```powershell
powershell -ExecutionPolicy Bypass -File ZmdTools\build_zmd.ps1
# 如需代理拉 NuGet：
# powershell -ExecutionPolicy Bypass -File ZmdTools\build_zmd.ps1 -NuGetProxy http://127.0.0.1:7890
```

### 第 2 步：一把梭（推荐）
```powershell
# 仅还原 metadata（默认读 E:\Endfield Game，输出到仓库下 zmd_restore_out）
python ZmdTools\zmd_metadata_restore.py

# 还原 metadata + 自动定位 CR/MR + 跑 Il2CppDumper + TVM 过滤（全套约 50 秒）
python ZmdTools\zmd_metadata_restore.py --dumper --out-dir "D:\zmd_out"

# 用 bat 跑（参数原样透传）
ZmdTools\zmd_metadata_restore.bat --dumper --out-dir "D:\zmd_out"
```

常用参数：
- `--game-dir <路径>`：指定游戏安装根目录（默认 `E:\Endfield Game`）。
- `--metadata <路径>`：直接指定 `global-metadata.dat` 文件路径（优先于 `--game-dir`）。
- `--out-dir <路径>`：输出目录（**不允许在游戏目录内**）。
- `--dumper`：开启全链路导出和 TVM 过滤。
- `--dumper-exe <路径>`：手动指定定制版 `Il2CppDumper.exe`（默认自动找 `<仓库>/build_out/Il2CppDumper.exe`）。

### 第 3 步：手动模式调用 Il2CppDumper（如果你已经有还原好的 metadata 和已知注册表地址）
```powershell
.\build_out\Il2CppDumper.exe `
    "GameAssembly.dll的路径" `
    "global-metadata.restored.dat的路径" `
    "D:\dump_out" `
    0x18C6A0B90 0x18C6A0F20
```
> 注：上面 `0x18C6A0B90` / `0x18C6A0F20` 是 `1.7.2` 构建的地址，其他构建请用 `ZmdTools\zmd_metadata_restore.py --dumper` 自动定位，或自行用 IDA 查找。

---

## 4. 输出说明与验证

`--dumper` 跑完会在 `<out-dir>/il2cpp_dump/` 下得到：
- `DummyDll/`：168 个合法 .NET DLL，**推荐直接用 dnSpyEx / ILSpy 打开看类继承、接口、字段偏移和常量值**（方法体为空壳）。
- `dump.cs`：全部类声明、`RVA`/`Offset`/`VA`、字段偏移、常量值。
- `il2cpp.h`、`script.json`（`Address` 字段为 **RVA**，导入 IDA 时注意加上模块基址 `0x180000000`，或用 Il2CppDumper 自带的 `ida_py3.py` / `ida_with_struct_py3.py` 自动处理）、`stringliteral.json`（字符串字面量，导 IDA 可让 `ldstr` 伪代码显示明文）。
- `script_plain.json` 与 `tvm_internal_methods.txt`：TVM 过滤结果。

### 实测校验数据（针对 1.7.2 构建）
- `TypeDef`：**62,019** 项（官方布局 88B）；`MethodDef`：**482,012** 项（32B）；`FieldDef`：**333,657** 项（12B）。
- 注册表（VA / RVA）：
  - `CodeRegistration`：`0x18C6A0B90` / RVA `0xC6A0B90`（`codeGenModulesCount=168`，所有模块 `methodPointerCount` 总和 = `482,012`）。
  - `MetadataRegistration`：`0x18C6A0F20` / RVA `0xC6A0F20`（`fieldOffsetsCount=62,019`，`typeDefinitionsSizesCount=62,019`，`typesCount=225,843`）。
- TVM 分布：
  - `script.json` 中 `ScriptMethod` 共 **990,089** 项（含泛型实例），**入口地址 100% 都在明文 `il2cpp` 节内**（0 个直接落在 `.tvm0`）。
  - 仅 **3,817 项（0.386%）** 的宿主函数体内部含直接跳入 `.tvm0` 的 `E8/E9` 分支（主要是 `IFix` 和 `XLua` 框架自身保护代码）。
- 正确性交叉验证：
  - `GameApp.Update` RVA = `0x4745920`（与本机 CrashSight 真实异常栈帧地址 `0x47459F8` 落在函数内 `+0xD8` 处吻合）。
  - `ObjectContainer` 字段偏移：`allCharacters @ 0x90`、`allEnemies @ 0xA8`、`cameraPosition @ 0xF0`、`mainCharPosition @ 0x108`（连续 `Vector3` 打包正确）。

---

## 5. 许可证与致谢

基于 Perfare 的 Il2CppDumper（MIT License，见根目录 `LICENSE`）修改。原版 GUI/格式解析/生成器等绝大部分代码归原作者及贡献者所有；本仓库仅包含针对终末地 PC 样本的适配与辅助脚本。
