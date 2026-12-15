#include "Syscalls.h"
#include "Globals.h"
#include "Memory.h"
#include "PEBWalk.h"
#include "generated/BuildConfig.h"
#if (CHARON_USE_INDIRECT_SYSCALL && CHARON_USE_HASH_SYSCALL) || CHARON_USE_HASH_SECTION
#include "generated/ApiHashes.h"
#endif

/* ==================== 内部辅助函数 ==================== */

/** @brief 获取 ntdll.dll 的 .text 节区边界，供存根扫描与邻近推算越界防御使用 */
static bool GetNtdllTextSection(SectionInfo* sec) {
    if (!pNtdll || !sec) {
        return false;
    }

#if CHARON_USE_HASH_SECTION
    return GetSectionAddrByHash(pNtdll, CHARON_HASH_SEC_TEXT, sec);
#else
    return GetSectionAddrByName(pNtdll, ".text", sec);
#endif
}

#if CHARON_USE_INDIRECT_SYSCALL

/* ==================== 受管 SSN 表与系统调用描述符 ==================== */

/** @brief 供 SyscallsAsm.S 按索引直接读取的运行时 SSN 查找表 */
WORD g_SyscallSSNs[SYS_COUNT] = {
#define SYSCALL_ENTRY(ret, cc, name, args) CHARON_INVALID_SSN,
#include "SyscallTable.def"
#undef SYSCALL_ENTRY
};

typedef struct _SYSCALL_DESCRIPTOR {
#if CHARON_USE_HASH_SYSCALL
    DWORD64 Hash;
#else
    PCSTR   Name;
#endif
} SYSCALL_DESCRIPTOR;

static const SYSCALL_DESCRIPTOR g_SyscallTable[SYS_COUNT] = {
#if CHARON_USE_HASH_SYSCALL
#define SYSCALL_ENTRY(ret, cc, name, args) { CHARON_HASH_##name },
#else
#define SYSCALL_ENTRY(ret, cc, name, args) { #name },
#endif
#include "SyscallTable.def"
#undef SYSCALL_ENTRY
};

/** @brief 批量重置所有受管 SSN 为无效哨兵值 */
static VOID ResetSyscallSSNs(VOID) {
    for (SIZE_T i = 0; i < SYS_COUNT; i++) {
        g_SyscallSSNs[i] = CHARON_INVALID_SSN;
    }
}

/* ==================== 间接系统调用初始化与查询接口 ==================== */

/**
 * @brief 初始化间接系统调用跳板地址（SyscallAddress）并绑定全部受管 SSN
 *
 * @details 优先从 ntdll!ZwCompactKeys 提取干净的 syscall; ret (0F 05 C3) 地址，
 *          未命中时回退扫描 ntdll .text 节；随后为 SyscallTable.def 内全部系统调用解析 SSN。
 *
 * @return bool  跳板地址与全部受管 SSN 均初始化成功返回 true，否则返回 false
 */
bool SysInit(VOID) {
    SyscallAddress = NULL;
    ResetSyscallSSNs();

    SectionInfo ntdllText = { 0 };
    if (!GetNtdllTextSection(&ntdllText)) {
        return false;
    }

    PBYTE secStart = ntdllText.addr;
    PBYTE secEnd = ntdllText.addr + ntdllText.size;

    /* 优先从 ZwCompactKeys 存根提取干净的 syscall; ret (0F 05 C3) 跳板地址 */
#if CHARON_USE_HASH_SYSCALL
    PBYTE funcAddr = (PBYTE)GetFuncAddrByHash(pNtdll, CHARON_HASH_ZwCompactKeys);
#else
    PBYTE funcAddr = (PBYTE)GetFuncAddrByName(pNtdll, "ZwCompactKeys");
#endif
    PBYTE foundSyscall = NULL;
    if (funcAddr && funcAddr >= secStart && funcAddr < secEnd) {
        SIZE_T avail = (SIZE_T)(secEnd - funcAddr);
        SIZE_T limit = avail < (10 * 0x20) ? avail : (10 * 0x20);
        for (SIZE_T i = 0; i + 2 < limit; i++) {
            if (funcAddr[i] == 0x0F && funcAddr[i + 1] == 0x05 && funcAddr[i + 2] == 0xC3) {
                foundSyscall = &funcAddr[i];
                break;
            }
        }
    }

    /* 若目标存根被 Hook 或未命中，则回退扫描 ntdll .text 中的 syscall; ret */
    if (!foundSyscall) {
        GadgetInfo gi = { 3, 0xC3050F };
        foundSyscall = (PBYTE)FindGadget(&ntdllText, &gi);
    }

    if (!foundSyscall) {
        return false;
    }

    for (SIZE_T i = 0; i < SYS_COUNT; i++) {
#if CHARON_USE_HASH_SYSCALL
        PVOID ntAddr = GetFuncAddrByHash(pNtdll, g_SyscallTable[i].Hash);
#else
        PVOID ntAddr = GetFuncAddrByName(pNtdll, g_SyscallTable[i].Name);
#endif
        WORD ssn = 0;
        if (!ntAddr || !GetSSN(ntAddr, &ssn)) {
            ResetSyscallSSNs();
            return false;
        }
        g_SyscallSSNs[i] = ssn;
    }

    SyscallAddress = foundSyscall;
    return true;
}

/**
 * @brief 查询指定受管系统调用已绑定的 SSN
 *
 * @param[in]  id  受管系统调用枚举索引
 *
 * @return WORD  成功返回对应 SSN，未初始化或索引越界返回 CHARON_INVALID_SSN
 */
WORD GetSyscallSSN(SYSCALL_ID id) {
    if (id < 0 || id >= SYS_COUNT) {
        return CHARON_INVALID_SSN;
    }

    return g_SyscallSSNs[id];
}

#endif

/* ==================== 通用 SSN 解析接口 ==================== */

/**
 * @brief 解析系统调用函数对应的系统调用号（SSN）
 *
 * @details 优先直接匹配存根字节序；若函数已被 Hook，依次尝试邻近存根推算（CalculateSSN）
 *          与 ntdll Zw* 导出地址排序推算（SortSSN）。
 *
 * @param[in]   funcaddr  ntdll 中 Nt/Zw 导出函数地址
 * @param[out]  ssn       接收系统调用号的输出指针
 *
 * @return bool  解析成功返回 true，失败返回 false
 */
bool GetSSN(PVOID funcaddr, PWORD ssn) {
    if (!funcaddr || !ssn) {
        return false;
    }

    if (MatchSSN(funcaddr, ssn)) {
        return true;
    }
    if (CalculateSSN(funcaddr, ssn)) {
        return true;
    }
    return SortSSN(funcaddr, ssn);
}

/**
 * @brief 通过直接匹配未 Hook 的 mov r10, rcx; mov eax, <ssn> 指令提取 SSN
 *
 * @param[in]   funcaddr  目标系统调用函数起始地址
 * @param[out]  ssn       接收系统调用号的输出指针
 *
 * @return bool  匹配成功返回 true，否则返回 false
 */
bool MatchSSN(PVOID funcaddr, PWORD ssn) {
    if (!funcaddr || !ssn) {
        return false;
    }

    PBYTE addr = (PBYTE)funcaddr;

    /* 快速拒绝常见入口 Hook 模式（jmp rel32 / jmp rel8 / jmp [rip+disp32] / Tartarus' Gate） */
    if (addr[0] == 0xE9 ||
        addr[0] == 0xEB ||
        (addr[0] == 0xFF && addr[1] == 0x25) ||
        (addr[0] == 0x4C && addr[1] == 0x8B && addr[2] == 0xD1 && addr[3] == 0xE9)) {
        return false;
    }

    for (DWORD i = 0; i < 32 - 7 && addr[i] != 0xC3; i++) {
        /*
         * MOV R10, RCX   (4C 8B D1)
         * MOV EAX, <ssn> (B8 <low> <high> 00 00)
         */
        if (addr[i] == 0x4C &&
            addr[i + 1] == 0x8B &&
            addr[i + 2] == 0xD1 &&
            addr[i + 3] == 0xB8 &&
            addr[i + 6] == 0x00 &&
            addr[i + 7] == 0x00) {
            WORD high = addr[i + 5];
            WORD low = addr[i + 4];
            *ssn = (WORD)((high << 8) | low);
            return true;
        }
    }

    return false;
}

/**
 * @brief 当目标存根被 Hook 时，按 32 字节步长扫描邻近存根推算 SSN
 *
 * @param[in]   funcaddr  目标系统调用函数起始地址
 * @param[out]  ssn       接收推算系统调用号的输出指针
 *
 * @return bool  推算成功返回 true，否则返回 false
 */
bool CalculateSSN(PVOID funcaddr, PWORD ssn) {
    if (!funcaddr || !ssn) {
        return false;
    }

    SectionInfo ntdllText = { 0 };
    if (!GetNtdllTextSection(&ntdllText)) {
        return false;
    }

    PBYTE secStart = ntdllText.addr;
    PBYTE secEnd = ntdllText.addr + ntdllText.size;
    PBYTE base = (PBYTE)funcaddr;
    if (base < secStart || base >= secEnd) {
        return false;
    }

    WORD result = 0;
    for (DWORD i = 1; i < 200; i++) {
        SIZE_T offset = (SIZE_T)i * 32;

        if ((SIZE_T)(base - secStart) >= offset) {
            PBYTE up = base - offset;
            if ((SIZE_T)(secEnd - up) >= 32 && MatchSSN(up, &result)) {
                if ((DWORD)result + i <= 0xFFFFU) {
                    *ssn = (WORD)(result + i);
                    return true;
                }
            }
        }

        if ((SIZE_T)(secEnd - base) >= offset + 32) {
            PBYTE down = base + offset;
            if (MatchSSN(down, &result)) {
                if ((DWORD)result >= i) {
                    *ssn = (WORD)(result - i);
                    return true;
                }
            }
        }
    }

    return false;
}

/**
 * @brief 通过对 ntdll 全部 Zw* 导出函数 RVA 升序排序推算目标存根的 SSN（NR）
 *
 * @details 不依赖存根内部字节序（对全量内联 Hook 免疫），排序后目标 RVA 的 0 起始下标即为 SSN。
 *
 * @param[in]   funcaddr  ntdll 中 Nt/Zw 系统调用函数起始地址
 * @param[out]  ssn       接收推算系统调用号的输出指针
 *
 * @return bool  推算成功返回 true，否则返回 false
 */
bool SortSSN(PVOID funcaddr, PWORD ssn) {
    if (!funcaddr || !ssn || !pNtdll) {
        return false;
    }

    SectionInfo ntdllText = { 0 };
    if (!GetNtdllTextSection(&ntdllText)) {
        return false;
    }

    PBYTE base = (PBYTE)pNtdll;
    PBYTE target = (PBYTE)funcaddr;
    if (target < ntdllText.addr || target >= ntdllText.addr + ntdllText.size) {
        return false;
    }

    if (*(PWORD)base != 0x5A4D) {
        return false;
    }
    PBYTE ntHeader = *(PDWORD)(base + 0x3C) + base;
    if (*(PDWORD)ntHeader != 0x00004550) {
        return false;
    }

    DWORD eatRva  = *(PDWORD)(ntHeader + 0x88);
    DWORD eatSize = *(PDWORD)(ntHeader + 0x8C);
    if (!eatRva || !eatSize) {
        return false;
    }

    PBYTE eatAddr           = base + eatRva;
    DWORD numOfFunctions    = *(PDWORD)(eatAddr + 0x14);
    DWORD numOfNames        = *(PDWORD)(eatAddr + 0x18);
    DWORD funcsRva          = *(PDWORD)(eatAddr + 0x1C);
    DWORD namesRva          = *(PDWORD)(eatAddr + 0x20);
    DWORD ordinalsRva       = *(PDWORD)(eatAddr + 0x24);
    if (!numOfNames || !funcsRva || !namesRva || !ordinalsRva) {
        return false;
    }

    PDWORD addrOfFunctions    = (PDWORD)(base + funcsRva);
    PDWORD addrOfNames        = (PDWORD)(base + namesRva);
    PWORD  addrOfNameOrdinals = (PWORD)(base + ordinalsRva);

    PDWORD zwRvas = (PDWORD)MemAlloc((SIZE_T)numOfNames * sizeof(DWORD));
    if (!zwRvas) {
        return false;
    }

    DWORD zwCount = 0;
    for (DWORD i = 0; i < numOfNames; i++) {
        PCSTR name = (PCSTR)(base + addrOfNames[i]);
        if (name[0] != 'Z' || name[1] != 'w') {
            continue;
        }

        WORD ord = addrOfNameOrdinals[i];
        if (ord >= numOfFunctions) {
            continue;
        }

        DWORD rva = addrOfFunctions[ord];
        if (!rva || (rva >= eatRva && rva < eatRva + eatSize)) {
            continue;
        }

        zwRvas[zwCount++] = rva;
    }

    /* 希尔排序升序排列 Zw* 导出 RVA */
    for (DWORD gap = zwCount / 2; gap > 0; gap /= 2) {
        for (DWORD i = gap; i < zwCount; i++) {
            DWORD temp = zwRvas[i];
            DWORD j    = i;
            while (j >= gap && zwRvas[j - gap] > temp) {
                zwRvas[j] = zwRvas[j - gap];
                j -= gap;
            }
            zwRvas[j] = temp;
        }
    }

    /* 去重（防止极少数别名导出共享 RVA 影响下标） */
    DWORD uniqueCount = 0;
    for (DWORD i = 0; i < zwCount; i++) {
        if (uniqueCount == 0 || zwRvas[i] != zwRvas[uniqueCount - 1]) {
            zwRvas[uniqueCount++] = zwRvas[i];
        }
    }

    DWORD targetRva = (DWORD)(target - base);
    DWORD lo        = 0;
    DWORD hi        = uniqueCount;
    bool  found     = false;

    while (lo < hi) {
        DWORD mid = lo + (hi - lo) / 2;
        if (zwRvas[mid] == targetRva) {
            if (mid <= 0xFFFFU) {
                *ssn  = (WORD)mid;
                found = true;
            }
            break;
        }
        if (zwRvas[mid] < targetRva) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    MemFree((PVOID*)&zwRvas);
    return found;
}
