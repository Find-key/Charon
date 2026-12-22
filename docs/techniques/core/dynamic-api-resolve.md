# 动态 API 解析全流程（PEB → LDR → EAT → 导出转发）

**对应源码**：[PEBWalk.c](../../../src/core/PEBWalk.c)、[ApiResolve.c](../../../src/core/ApiResolve.c)、[WinApi.h](../../../include/WinApi.h)

---

## 1. 常规静态调用 vs 动态解析

常规 C 程序调用 `CreateProcessW` 时，编译器会生成对 IAT（Import Address Table）的引用，Windows 加载器在进程启动时按导入表把地址填好——结果是：
- 可执行文件里直接列出它依赖的 DLL 与函数名；
- 无法直接引用未在 `.lib` 导入库里公开的 NT 接口。

**动态 API 解析**则不在导入表中登记这些 API，而是在运行时自己走一遍“加载器找函数”的路：

```text
gs:[0x60] (PEB)
  └── PEB->Ldr (PEB_LDR_DATA)
        └── InLoadOrderModuleList (双向链表)
              └── LDR_DATA_TABLE_ENTRY { DllBase, BaseDllName }
                    └── PE32+ 导出表 (IMAGE_EXPORT_DIRECTORY / EAT)
                          ├── 常规 RVA  -> DllBase + funcRva
                          └── 转发 RVA  -> 解析 "<Mod>.<Sym|#Ord>" 并递归
```

---

## 2. 第一步：读取 `PEB` 与模块链表（`PLIInit`）

在 Windows x64 上，段寄存器 `gs` 指向当前线程的 **TEB**，`TEB + 0x60` 存放进程唯一的 **PEB** 指针：

1. `__readgsqword(0x60)` 取得 `PPEB peb`。
2. 保存 `g_PEBAddress = (PBYTE)peb`、`g_LdrAddress = (PBYTE)peb->Ldr`。
3. 保存 `g_InLoadOrderListHead = &peb->Ldr->InLoadOrderModuleList`。
   - **关键陷阱**：`InLoadOrderModuleList` 是**哨兵头节点**（不是模块本身），遍历必须从 `head->Flink` 开始，遇到 `link == head` 立即结束；否则误读 `DllBase` / `BaseDllName` 会直接触发 `0xC0000005` 访问违例。
4. 同时从 `peb->ImageBaseAddress` 解析当前主映像的 `ImageSize` 和 `.text` 节区范围 `Text`（供后续 `SleepObf` 使用）。

---

## 3. 第二步：定位模块基址与按需加载（`EnsureModuleLoaded`）

`ApiInit()` 按 `API_MODULE_ID` 顺序遍历 `MOD_NTDLL (0)` → `MOD_KERNEL32 (1)` → `MOD_ADVAPI32 (2)`：

1. **查已加载模块**：遍历 `InLoadOrderModuleList`，读取每个节点的 `BaseDllName`（`UNICODE_STRING`），忽略 ASCII 大小写比对（`GetDLLBaseAddrByHash` 或 `GetDLLBaseAddrByName`），因为 Windows 常见 `KERNEL32.DLL` 等大写形式。
2. **未加载则按需载入**：例如 `advapi32.dll` 默认未必已在进程内。此时调用已解析好的 `API.LdrLoadDll` 载入模块并写入 `g_Modules[mod]`。
   - **顺序依赖**：`MOD_NTDLL = 0` 必须排在首位，且 `LdrLoadDll`、`LdrGetProcedureAddress` 必须排在 `ApiTable.def` 的 `MOD_NTDLL` 分组最前面。
   - **模块名混淆**：若开启 `CHARON_OBFUSCATE_MODULE_NAMES`，只在栈上临时解码 XOR 宽串，调用 `LdrLoadDll` 返回后立刻用 `volatile WCHAR*` 擦除。

---

## 4. 第三步：定位导出表与查找函数（`GetEatInfo` / `GetFuncAddrBy*`）

拿到模块基址 `dll` 后，解析其 PE32+ 导出表（EAT）：

1. **严格边界校验（`GetPeNtHeaders64` + `GetEatInfo`）**：
   - 检查 DOS 签名（`MZ`）、`e_lfanew` 范围、NT 签名（`PE\0\0`）、PE32+ Magic（`0x020B`）；
   - 检查导出目录 `DataDirectory[0]` 的 RVA/Size 及三个数组（`AddressOfFunctions`、`AddressOfNames`、`AddressOfNameOrdinals`）全部落在 `SizeOfImage` 内。
2. **按名 / 按哈希查找**：
   - 遍历 `0..NumberOfNames-1`，取出导出名 C 字符串（先验证字符串在映像内以 `'\0'` 结尾）；
   - 名称或哈希匹配后，用 `ordIdx = AddressOfNameOrdinals[i]` 作为下标读取 `funcRva = AddressOfFunctions[ordIdx]`（**大小写敏感**，与 Windows 导出规则一致）。
3. **按序号查找**：
   - 检查 `ordinal >= eat.OrdinalBase`，再取下标 `funcIdx = ordinal - eat.OrdinalBase` 读取 `AddressOfFunctions[funcIdx]`。

---

## 5. 第四步：处理导出转发（Forwarder）

很多 Windows API 并不直接在当前 DLL 里实现，而是转发到另一个模块，例如：
- `advapi32!SystemFunction032` → `CRYPTSP.SystemFunction032`
- `kernel32!AcquireSRWLockExclusive` → `NTDLL.RtlAcquireSRWLockExclusive`
- `kernel32!AddDllDirectory` → `api-ms-win-core-libraryloader-*.AddDllDirectory`

判断方法非常简单：**当 `funcRva` 落在导出目录区间 `[EatRva, EatRva + EatSize)` 内时**，它不是代码地址，而是一个 ASCII 转发字符串 `"<Module>.<Export>"` 或 `"<Module>.#<Ordinal>"`：

1. 按最后一个 `.` 拆分模块名与目标符号/序号；若模块名不含扩展名分隔符，按 PE 规则补全 `.dll`。
2. 先在 PEB 中按名查找目标模块；若未加载，调用 `LoadForwardedDll`（内部 `LdrLoadDll`，同时原生支持 Windows **API Set** 虚拟模块重定向）。
3. 若目标以 `#` 开头，解析十进制序号走 `GetFuncAddrByOrdinalImpl`；否则走 `GetFuncAddrByNameImpl` 递归解析。
4. **防循环保护**：限制最大递归深度 `CHARON_MAX_FORWARD_DEPTH = 16`，避免恶意构造或异常转发链导致栈溢出。

---

## 6. 第五步：写入 `WIN_API` 表与失败回滚（`ApiInit`）

- `ResolveSingleApi` 在 `hash` 模式下调用 `GetFuncAddrByHash`；在 `name` 模式下优先手写 EAT 解析，未命中时回退至 `API.LdrGetProcedureAddress`。
- 成功得到的函数指针通过 `MemCopy((PBYTE)&API + desc->Offset, &addr, sizeof(PVOID))` 填入全局 `API` 结构体对应槽位。
- **原子失败清理**：任意一个模块或 API 解析失败时，`ApiInit()` 用 `volatile BYTE*` 把整个 `API` 结构体清零并清空 `g_Modules`，避免调用方误用半初始化指针。

---

## 7. 检测与观察视角

- 虽然 PE 静态导入表不再出现这些 API 名称，但进程启动后对 `ntdll` / `kernel32` 的大量导出表内存读取、以及后续调用目标函数产生的内核事件（ETW、回调），仍然可被运行时监测捕获。
- `LdrLoadDll` 加载新 DLL 时仍会触发正常的映像加载通知（`PsSetLoadImageNotifyRoutine`）。
