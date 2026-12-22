# 为什么需要 API Hash 与模块名混淆

**对应源码**：[charon.zon](../../../charon.zon)、[build.zig](../../../build.zig)、[NativeUtils.c](../../../src/core/NativeUtils.c)、[ApiResolve.c](../../../src/core/ApiResolve.c)

---

## 1. 为什么要做 API Hash（而不直接传明文字符串）

即使改用动态 API 解析（消除了 IAT 导入表），如果你在代码里直接写：

```c
GetFuncAddrByName(pNtdll, "NtAllocateVirtualMemory");
GetFuncAddrByName(pNtdll, "NtWriteVirtualMemory");
```

这些字符串仍会以明文出现在可执行文件的 `.rdata` 节里。任何基础的 `strings` 扫描或 YARA 静态规则，几毫秒就能枚举出程序准备调用哪些敏感原语。

把查找过程改为**编译期计算哈希 + 运行时比对哈希**：
- 可执行文件里只保留 64 位整数常量（例如 `0x...ULL`），不再出现 `"NtAllocateVirtualMemory"` 等 API 名称明文；
- 节区名（`".text"`）、模块名（`"ntdll.dll"`）、系统调用定位符号（`"ZwCompactKeys"`）也可用同样的机制消除明文；
- 同时保持运行时代码足够简单：只需要几行整数运算循环，无任何 CRT 依赖。

---

## 2. 为什么要支持“可替换哈希算法 + 自定义 64 位盐值”

早期安全样本大多硬编码经典的 **32 位 `ROR13`**（如 Metasploit 使用的标准值），结果导致检测规则反过来**直接匹配已知的 32 位哈希常量**（“Hash 签名库”）。

Charon 做了三点改进：
1. **升级到 64 位哈希空间**：大幅降低与导出表中其他函数名偶然碰撞的概率。
2. **5 种可替换算法**（`build.zig` 与 `NativeUtils.c` 保持逐位一致）：

| 算法 | 基准种子 | 特点 |
| :--- | :--- | :--- |
| `fnv1a`（默认） | `0xCBF29CE484222325` | 极简、分布均匀、无额外状态 |
| `splitmix64` | `0x9E3779B97F4A7C15` | 步进乘法 + avalanche 收尾，雪崩效应强 |
| `djb2` | `5381` | `h * 33 + ch`，经典轻量实现 |
| `sdbm` | `0` | `ch + (h << 6) + (h << 16) - h` |
| `ror13` | `0` | 64 位右旋 13 位累加，兼容经典实验对照 |

3. **自定义 64 位盐值（`hash.seed` / `-Dseed`）**：
   - `build.zig` 计算 `effective_seed = defaultHashSeed(algo) ^ salt` 并写入生成的 `BuildConfig.h`；
   - 只要更换 `seed`，同一批 API 的全部 64 位哈希值都会完全改变，隔离不同构建产物的常量特征。

---

## 3. 为什么要单独对模块宽串做 XOR 混淆

有些地方**无法只靠哈希**：
- `PEB` 里查找已加载模块时，可以用 `HashUniLen` 比较 `BaseDllName`（无需明文）；
- 但如果模块尚未加载（例如 `advapi32.dll`），调用 `ntdll!LdrLoadDll` **必须**传入合法的 `UNICODE_STRING` 宽字符串路径。

Charon 因此由 `build.zig` 在编译期生成按模块 ID 和字符下标变化的逐位置 XOR 掩码：

```c
#define CHARON_MOD_MASK(modId, idx) \
    ((WCHAR)(0x5A3CU ^ (USHORT)((USHORT)(modId) * 0x1D5U) ^ (USHORT)((USHORT)(idx) * 0x097U)))
```

运行时 `EnsureModuleLoaded` 的流程：
1. 在栈数组 `wideBuf` 里逐字符异或解码；
2. 构造 `UNICODE_STRING` 调用 `LdrLoadDll`；
3. 调用返回后立即通过 `volatile WCHAR* scrub` 清零擦除栈上明文（加 `volatile` 防止编译器把“用完即弃的写零循环”优化掉）。

---

## 4. 大小写规则的细节

- **导出函数名（`Hash`）区分大小写**：PE 导出名本身大小写敏感。
- **模块名（`HashUni` / `HashUniLen`）与节区名（`HashIgnCaseN`）忽略 ASCII 大小写**：统一转小写后再步进哈希，避免 `KERNEL32.DLL` / `kernel32.dll` 或 `.TEXT` / `.text` 匹配失败。
- **空指针防御**：所有 `Hash*` 函数遇 `NULL` 输入返回 `0`；`GetDLLBaseAddrByHash(0)` 等会安全返回失败。

---

## 5. `stealth` / `debug` 与细粒度开关

在 [charon.zon](../../../charon.zon) 中可以按需切换：
- **`.preset = .stealth`**：默认全量哈希 + 模块名 XOR 混淆（减少静态明文残留）。
- **`.preset = .debug`**：全量明文名称（方便 WinDbg / 日志排查，且 `name` 模式下允许回退到 `LdrGetProcedureAddress`）。
- **`.overrides`**：可单独把 `api`、`module`、`section`、`syscall` 或 `obfuscate_module_names` 切回明文，定位某一个子域的问题。

---

## 6. Hash 和混淆的真实边界（重要认知）

- **它不是加密，也不提供安全保证**：逆向人员只要在调试器或静态分析中看到 `HashStep` 算法与 `CHARON_HASH_SEED`，就能对 `ntdll`/`kernel32` 导出表离线重算哈希表还原出全部函数名。
- **它只针对静态字符串层**：无法隐藏程序实际执行时的 API/内核行为、内存特征、线程活动与调用栈。因此安全研究里应把 API Hash 看作**基础静态噪声降低手段**，而非“隐身”机制。
