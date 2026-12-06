#include "Syscalls.h"
#include "Globals.h"
#include "PEBWalk.h"
#include "generated/BuildConfig.h"
#if CHARON_USE_HASH_SYSCALL
#include "generated/ApiHashes.h"
#endif

#include <stdio.h>

/**
 * @brief 在 ntdll 中定位可用的 syscall; ret 指令地址并写入 SyscallAddress
 */
VOID SysInit(VOID) {
    /* ZwCompactKeys 冷僻却有用，用于提取干净的 syscall; ret 跳板地址 */
#if CHARON_USE_HASH_SYSCALL
    PBYTE FunctionAddress = (PBYTE)GetFuncAddrByHash(pNtdll, CHARON_HASH_ZwCompactKeys);
#else
    PBYTE FunctionAddress = (PBYTE)GetFuncAddrByName(pNtdll, "ZwCompactKeys");
#endif
    if (!FunctionAddress) {
        printf("Syscall Not Found\n");
        return;
    }

    for (DWORD i = 0; i < 10 * 0x20; i++) {
        if (*(PWORD)&FunctionAddress[i] == 0x050F && FunctionAddress[i + 2] == 0xC3) {
            SyscallAddress = &FunctionAddress[i];
            break;
        }
    }

    if (SyscallAddress == NULL) {
        printf("Syscall Not Found\n");
    }
}

/**
 * @brief 解析系统调用函数对应的系统调用号（SSN）
 *
 * @details 优先直接匹配存根字节序；若函数已被 Hook，则尝试通过邻近存根推算。
 *
 * @param[in]   funcaddr  ntdll 中 Nt/Zw 导出函数地址
 * @param[out]  ssn       接收系统调用号的输出指针
 *
 * @return bool  解析成功返回 true，失败返回 false
 */
bool GetSSN(PVOID funcaddr, PWORD ssn) {
    if (!MatchSSN(funcaddr, ssn)) {
        if (!CalculateSSN(funcaddr, ssn)) {
            return false;
        }
    }

    return true;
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
    PBYTE addr = (PBYTE)funcaddr;
    for (DWORD i = 0; i < 32 - 7 && addr[i] != 0xC3; i++) {
        /*
         * MOV R10, RCX  (4C 8B D1)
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
    PBYTE base = (PBYTE)funcaddr;
    WORD Result = 0;
    for (BYTE i = 0; i < 200; i++) {
        PBYTE Address = base - 32 * i;
        if (MatchSSN(Address, &Result)) {
            *ssn = Result + i;
            return true;
        }

        Address = base + 32 * i;
        if (MatchSSN(Address, &Result)) {
            *ssn = Result - i;
            return true;
        }
    }

    return false;
}
