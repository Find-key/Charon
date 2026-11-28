#include "PEBWalk.h"
#include "Globals.h"
#include "NativeUtils.h"

static PBYTE PEBAddress = NULL;
static PBYTE LdrAddress = NULL;
static PBYTE InLoadOrderListHead = NULL;

/**
 * @brief 获取 PE/DLL 的指定节的地址
 */
bool GetSectionAddrByName(PVOID img, PCSTR name, SectionInfo* sec) {
    if (img && name && sec) {
        PBYTE base = (PBYTE)img;
        PBYTE NtHeader = *(PDWORD)(base + 0x3C) + base;
        WORD  NumberOfSections = *(PWORD)(NtHeader + 6);
        PBYTE SectionsTable = *(PWORD)(NtHeader + 4 + 0x10) + 4 + 20 + NtHeader;
        for (WORD i = 0; i < NumberOfSections; i++) {
            /*
             * 通过比对 SectionsTable 的每一项的 SectionName 字段来确定项
             */
            if (CmpStrsIgnCase(name, (PCSTR)(SectionsTable + i * 0x28))) {
                sec->addr = *(PDWORD)(SectionsTable + 0x28 * i + 0xC) + base;
                sec->size = *(PDWORD)(SectionsTable + 0x28 * i + 0x8);
                return true;
            }
        }
    }

    return false;
}

/**
 * @brief 初始化 PEB、Ldr、InLoadOrderModuleList 地址
 */
VOID PLIInit(VOID) {
    PEBAddress = (PBYTE)__readgsqword(0x60);
    LdrAddress = *(PBYTE*)(PEBAddress + 0x18);
    InLoadOrderListHead = LdrAddress + 0x10;

    ImageAddress = *(PVOID*)(PEBAddress + 0x10);
    PBYTE NtHeader = *(PDWORD)((PBYTE)ImageAddress + 0x3C) + (PBYTE)ImageAddress;
    ImageSize = *(PDWORD)(NtHeader + 0x50);

    GetSectionAddrByName(ImageAddress, ".text", &Text);
}

/**
 * @brief 通过动态链接库（DLL）的名称来获取在内存中的基地址
 *
 * @details 不断比对 InLoadOrderModuleList 中每一项的 BaseDllName 的值
 *
 * @param[in]  dllname  动态链接库的名称
 *
 * @return HMODULE  成功返回动态链接库基址，失败返回 NULL
 */
HMODULE GetDLLBaseAddrByName(PCSTR dllname) {
    if (!dllname || !InLoadOrderListHead) {
        return NULL;
    }

    for (PBYTE entry = *(PBYTE*)InLoadOrderListHead;
         entry != InLoadOrderListHead;
         entry = *(PBYTE*)entry) {
        PCWSTR baseName = *(PCWSTR*)(entry + 0x60);
        if (baseName && CmpStrAndUniIgnCase(dllname, baseName)) {
            return *(HMODULE*)(entry + 0x30);
        }
    }

    return NULL;
}

/**
 * @brief 通过动态链接库（DLL）名称的哈希值来获取在内存中的基地址
 *
 * @param[in]  hash  动态链接库名称的哈希值
 *
 * @return HMODULE  成功返回动态链接库基址，失败返回 NULL
 */
HMODULE GetDLLBaseAddrByHash(DWORD64 hash) {
    if (!InLoadOrderListHead) {
        return NULL;
    }

    for (PBYTE entry = *(PBYTE*)InLoadOrderListHead;
         entry != InLoadOrderListHead;
         entry = *(PBYTE*)entry) {
        PCWSTR baseName = *(PCWSTR*)(entry + 0x60);
        if (baseName && hash == HashUni(baseName)) {
            return *(HMODULE*)(entry + 0x30);
        }
    }

    return NULL;
}

/**
 * @brief 根据函数名称从动态链接库中获取函数地址
 *
 * @details 解析动态链接库的导出地址表，比对导出的函数名
 *
 * @param[in]  dll       动态链接库基址
 * @param[in]  funcname  函数名称
 *
 * @return PVOID  成功返回函数地址，失败返回 NULL
 */
PVOID GetFuncAddrByName(HMODULE dll, PCSTR funcname) {
    if (!dll || !funcname) {
        return NULL;
    }

    PBYTE base = (PBYTE)dll;
    PBYTE NTHeaderAddress = *(PDWORD)(base + 0x3C) + base;
    PBYTE EATAddress = *(PDWORD)(NTHeaderAddress + 0x88) + base;
    DWORD EATSize = *(PDWORD)(NTHeaderAddress + 0x8C);

    DWORD NumberOfNames = *(PDWORD)(EATAddress + 0x18);
    PDWORD AddressOfFunctions = (PDWORD)(*(PDWORD)(EATAddress + 0x1C) + base);
    PDWORD AddressOfNames = (PDWORD)(*(PDWORD)(EATAddress + 0x20) + base);
    PWORD  AddressOfNameOrdinals = (PWORD)(*(PDWORD)(EATAddress + 0x24) + base);

    for (DWORD i = 0; i < NumberOfNames; i++) {
        if (CmpStrsIgnCase(funcname, (PCSTR)(AddressOfNames[i] + base))) {
            PBYTE addr = (PBYTE)(AddressOfFunctions[AddressOfNameOrdinals[i]] + base);
            if (EATAddress <= addr && addr <= EATAddress + EATSize) {
                /* TODO: 导入转发 */
                return NULL;
            }

            return addr;
        }
    }

    return NULL;
}

/**
 * @brief 根据函数名称的哈希值从动态链接库中获取函数地址
 *
 * @param[in]  dll   动态链接库基址
 * @param[in]  hash  函数名称的哈希值
 *
 * @return PVOID  成功返回函数地址，失败返回 NULL
 */
PVOID GetFuncAddrByHash(HMODULE dll, DWORD64 hash) {
    if (!dll) {
        return NULL;
    }

    PBYTE base = (PBYTE)dll;
    PBYTE NTHeaderAddress = *(PDWORD)(base + 0x3C) + base;
    PBYTE EATAddress = *(PDWORD)(NTHeaderAddress + 0x88) + base;
    DWORD EATSize = *(PDWORD)(NTHeaderAddress + 0x8C);

    DWORD NumberOfNames = *(PDWORD)(EATAddress + 0x18);
    PDWORD AddressOfFunctions = (PDWORD)(*(PDWORD)(EATAddress + 0x1C) + base);
    PDWORD AddressOfNames = (PDWORD)(*(PDWORD)(EATAddress + 0x20) + base);
    PWORD  AddressOfNameOrdinals = (PWORD)(*(PDWORD)(EATAddress + 0x24) + base);

    for (DWORD i = 0; i < NumberOfNames; i++) {
        if (hash == Hash((PCSTR)(AddressOfNames[i] + base))) {
            PBYTE addr = (PBYTE)(AddressOfFunctions[AddressOfNameOrdinals[i]] + base);
            if (EATAddress <= addr && addr <= EATAddress + EATSize) {
                /* TODO: 导入转发 */
                return NULL;
            }

            return addr;
        }
    }

    return NULL;
}

/**
 * @brief 根据导出函数的序号从动态链接库中获取函数地址
 *
 * @param[in]  dll      动态链接库基址
 * @param[in]  ordinal  导出函数的序号（从 1 开始）
 *
 * @return PVOID  成功返回函数地址，失败返回 NULL
 */
PVOID GetFuncAddrByOrdinal(HMODULE dll, ULONG ordinal) {
    if (!dll) {
        return NULL;
    }

    PBYTE base = (PBYTE)dll;
    PBYTE NTHeaderAddress = *(PDWORD)(base + 0x3C) + base;
    PBYTE EATAddress = *(PDWORD)(NTHeaderAddress + 0x88) + base;

    DWORD NumberOfFunctions = *(PDWORD)(EATAddress + 0x14);
    if (ordinal == 0 || ordinal > NumberOfFunctions) {
        return NULL;
    }

    PDWORD AddressOfFunctions = (PDWORD)(*(PDWORD)(EATAddress + 0x1C) + base);

    return (PVOID)(AddressOfFunctions[ordinal - 1] + base);
}
