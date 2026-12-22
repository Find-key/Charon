# 三级 SSN 解析链（MatchSSN → CalculateSSN → SortSSN）

**对应源码**：[Syscalls.c](../../../src/syscalls/Syscalls.c)

Windows 不同版本的系统调用号（SSN）并不固定，不能硬编码。`GetSSN(funcaddr, &ssn)` 采用由快到稳的三级解析链：

```text
MatchSSN(funcaddr)       # 1. 直接匹配未 Hook 存根字节序
  └── 失败 -> CalculateSSN(funcaddr)  # 2. 按 32 字节步长扫邻近干净存根推算
                └── 失败 -> SortSSN(funcaddr)   # 3. 收集全部 Zw* 导出 RVA 排序取下标
```

---

## 第 1 级：`MatchSSN`（直接匹配）

正常未篡改的 x64 `ntdll` 系统调用存根开头固定为：

```text
4C 8B D1               mov r10, rcx
B8 <lo> <hi> 00 00     mov eax, <ssn>
```

执行逻辑：
1. 快速拒绝常见入口 Hook 前缀：
   - `E9`（`jmp rel32`）
   - `EB`（`jmp rel8`）
   - `FF 25`（`jmp qword ptr [rip + disp32]`）
   - `4C 8B D1 E9`（`mov r10, rcx; jmp rel32`，Tartarus' Gate 常见形态）
2. 在函数前 32 字节（遇 `0xC3` 提前停止）内匹配 `4C 8B D1 B8 <lo> <hi> 00 00`，拼接 `(high << 8) | low` 得到 SSN。

---

## 第 2 级：`CalculateSSN`（邻近存根推算）

当目标存根被 Hook 时，利用 `ntdll` 中相邻系统调用存根**通常按 SSN 顺序以 32 字节步长连续排列**的特性进行推算（Halo's / Tartarus' Gate 思路）：

1. 先校验 `funcaddr` 落在 `ntdll` `.text` 节区边界内。
2. 以 `i = 1..199`、`offset = i * 32` 双向探测（严格判断不越出 `secStart` / `secEnd`）：
   - 向上 `base - offset`：若命中干净存根 `result`，则当前 SSN = `result + i`（检查 `<= 0xFFFF` 防上溢）。
   - 向下 `base + offset`：若命中干净存根 `result`，则当前 SSN = `result - i`（检查 `result >= i` 防下溢）。

---

## 第 3 级：`SortSSN`（`Zw*` 导出 RVA 排序推算）

即使所有 `Nt*`/`Zw*` 存根入口都被内联 Hook，Windows 中 `Zw*` 存根的**导出地址（RVA）排列顺序仍然严格对应 SSN 升序**（SysWhispers / Freshy 思路）：

1. 在栈上开辟 `DWORD zwRvas[2048]`（避免依赖尚未初始化的 `CHARON_NT(NtAllocateVirtualMemory)`）。
2. 借助统一 `GetEatInfo` 遍历 `ntdll` 导出表，筛出所有以 `"Zw"` 开头且**非转发**的导出函数 RVA（上限 `CHARON_MAX_ZW_EXPORTS = 2048`）。
3. 使用**希尔排序**对 `zwRvas` 升序排列。
4. **去重**：防止极少数别名导出共享同一 RVA 导致下标偏移。
5. 对目标 `targetRva = (DWORD)(target - pNtdll)` 做**二分查找**，命中的 0 起始下标即为 SSN。

---

## 边界与注意事项

- `GetSSN` / `MatchSSN` / `CalculateSSN` / `SortSSN` 均拒绝 `NULL` 指针与节区外地址。
- `CalculateSSN` 的 32 字节步长假设可能在未来极端 Windows 构建中变化，届时会平滑回退到 `SortSSN`。
- `SortSSN` 完全免疫存根内联 Hook，但仍依赖 `ntdll` 内存中的导出表未被篡改。
