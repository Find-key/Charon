#include "Syscalls.h"
#include "Globals.h"
#include "PEBWalk.h"

#include <stdio.h>

/**
 * @brief 初始化 Syscall 的地址
 */
VOID SysInit(VOID) {
    /* ZwCompactKeys 冷僻却有用，所以选择这个 */
    PBYTE FunctionAddress = (PBYTE)GetFuncAddrByName(pNtdll, "ZwCompactKeys");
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
 * @brief 通过字节匹配解析系统调用函数中的系统调用号（SSN）
 *
 * @param[in]   funcaddr  系统调用函数地址
 * @param[out]  ssn       储存解析结果的指针
 *
 * @return bool  成功返回 true，失败返回 false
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
 * @brief 通过字节匹配解析系统调用函数中的系统调用号（SSN）
 *
 * @param[in]   funcaddr  系统调用函数地址
 * @param[out]  ssn       储存解析结果的指针
 *
 * @return bool  成功返回 true，失败返回 false
 */
bool MatchSSN(PVOID funcaddr, PWORD ssn) {
    PBYTE addr = (PBYTE)funcaddr;
    for (DWORD i = 0; i < 32 - 7 && addr[i] != 0xC3; i++) {
        /*
         * MOV R10, RCX
         * MOV EAX, <syscall>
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
 * @brief 通过寻找未被 hook 的系统调用函数间接获得系统调用号（SSN）
 *
 * @param[in]   funcaddr  系统调用函数地址
 * @param[out]  ssn       储存解析结果的指针
 *
 * @return bool  成功返回 true，失败返回 false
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
