#pragma once

#include "WinTypes.h"

/* ==================== PE 节区与导出表信息结构 ==================== */

/** @brief PE 映像节区起始地址与大小 */
typedef struct _SectionInfo {
    PBYTE addr; /* 节区在内存中的虚拟地址 */
    DWORD size; /* 节区大小（VirtualSize） */
} SectionInfo;

/** @brief 经过边界校验的 PE32+ 导出目录（EAT）视图 */
typedef struct _EAT_INFO {
    PBYTE  Base;
    DWORD  ImageSize;
    DWORD  EatRva;
    DWORD  EatSize;
    DWORD  OrdinalBase;
    DWORD  NumberOfFunctions;
    DWORD  NumberOfNames;
    PDWORD AddressOfFunctions;
    PDWORD AddressOfNames;
    PWORD  AddressOfNameOrdinals;
} EAT_INFO;

/* ==================== 统一 PE / EAT 解析辅助接口 ==================== */

/**
 * @brief 校验 PE32+ 头并返回 NT 头指针与映像总大小
 */
bool GetPeNtHeaders64(PVOID img, PIMAGE_NT_HEADERS64* outNt, DWORD* outImageSize);

/**
 * @brief 校验并提取模块的 PE32+ 导出目录（EAT）信息
 */
bool GetEatInfo(HMODULE dll, EAT_INFO* eat);

/* ==================== PEB 遍历与导出解析接口 ==================== */

/**
 * @brief 初始化 PEB、Ldr、InLoadOrderModuleList 及主映像全局信息
 */
VOID PLIInit(VOID);

/**
 * @brief 通过 DLL 名称从 PEB 加载链表获取模块基址
 *
 * @param[in]  dllname  DLL 名称（忽略大小写，如 "ntdll.dll"）
 *
 * @return HMODULE  成功返回模块基址，未找到返回 NULL
 */
HMODULE GetDLLBaseAddrByName(PCSTR dllname);

/**
 * @brief 通过 DLL 名称哈希从 PEB 加载链表获取模块基址
 *
 * @param[in]  hash  由 HashUni 计算的 BaseDllName 哈希值
 *
 * @return HMODULE  成功返回模块基址，未找到返回 NULL
 */
HMODULE GetDLLBaseAddrByHash(DWORD64 hash);

/**
 * @brief 按导出函数名称解析模块中的函数地址（支持导出转发与 API Set）
 *
 * @param[in]  dll       目标模块基址
 * @param[in]  funcname  导出函数名称（区分大小写，与 Windows GetProcAddress 及 Hash() 一致）
 *
 * @return PVOID  成功返回函数地址，失败返回 NULL
 */
PVOID GetFuncAddrByName(HMODULE dll, PCSTR funcname);

/**
 * @brief 按导出函数名称哈希解析模块中的函数地址（支持导出转发）
 *
 * @param[in]  dll   目标模块基址
 * @param[in]  hash  由 Hash 计算的导出名称哈希值
 *
 * @return PVOID  成功返回函数地址，失败返回 NULL
 */
PVOID GetFuncAddrByHash(HMODULE dll, DWORD64 hash);

/**
 * @brief 按导出序号解析模块中的函数地址（支持导出转发）
 *
 * @param[in]  dll      目标模块基址
 * @param[in]  ordinal  导出序号（基于 EAT Ordinal Base）
 *
 * @return PVOID  成功返回函数地址，失败返回 NULL
 */
PVOID GetFuncAddrByOrdinal(HMODULE dll, ULONG ordinal);

/**
 * @brief 获取 PE 映像中指定名称节区的内存地址与大小
 *
 * @param[in]   img   PE 映像基址
 * @param[in]   name  节区名称（如 ".text"）
 * @param[out]  sec   接收节区信息的输出结构体指针
 *
 * @return bool  找到并写入 sec 返回 true，否则返回 false
 */
bool GetSectionAddrByName(PVOID img, PCSTR name, SectionInfo* sec);

/**
 * @brief 通过节区名称哈希获取 PE 映像中指定节区的内存地址与大小
 *
 * @param[in]   img   PE 映像基址
 * @param[in]   hash  由 Hash 计算的节区名称哈希值（忽略 ASCII 大小写）
 * @param[out]  sec   接收节区信息的输出结构体指针
 *
 * @return bool  找到并写入 sec 返回 true，否则返回 false
 */
bool GetSectionAddrByHash(PVOID img, DWORD64 hash, SectionInfo* sec);
