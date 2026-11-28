#pragma once

#include "WinTypes.h"
#include "PEBWalk.h"

/* ==================== Gadget 描述结构 ==================== */

/** @brief 字节模式搜索目标（最多支持 8 字节小端打包模式） */
typedef struct _GadgetInfo {
    DWORD   len;    /* 模式长度（1..8 字节） */
    DWORD64 gadget; /* 按小端序存放的待搜索字节序列 */
} GadgetInfo;

/* ==================== 虚拟内存与 Gadget 搜索接口 ==================== */

/**
 * @brief 在当前进程申请指定大小的可读可写内存（PAGE_READWRITE）
 *
 * @param[in]  size  申请的字节大小
 *
 * @return PVOID  成功返回内存基址，失败返回 NULL
 */
PVOID MemAlloc(SIZE_T size);

/**
 * @brief 释放通过 MemAlloc 申请的虚拟内存
 *
 * @param[in,out]  addr  指向待释放基址变量的指针
 *
 * @return bool  释放成功返回 true，否则返回 false
 */
bool MemFree(PVOID* addr);

/**
 * @brief 修改当前进程指定内存区域的页保护属性
 *
 * @param[in]  addr  目标内存基址
 * @param[in]  size  区域大小（字节）
 * @param[in]  perm  新的页保护常量（如 PAGE_READWRITE / PAGE_EXECUTE_READ）
 *
 * @return bool  修改成功返回 true，否则返回 false
 */
bool MemChg(PVOID addr, SIZE_T size, DWORD perm);

/**
 * @brief 无 CRT 字节拷贝（基于 rep movsb）
 *
 * @param[out]  taddr  目标缓冲区地址
 * @param[in]   oaddr  源缓冲区地址
 * @param[in]   size   拷贝字节数
 */
VOID MemCopy(PVOID taddr, LPCVOID oaddr, SIZE_T size);

/**
 * @brief 在指定 PE 节区范围内搜索指定字节模式（SSE2 加速）
 *
 * @param[in]  sec  待搜索的节区范围
 * @param[in]  gi   搜索模式描述（len 为 1..8）
 *
 * @return PVOID  成功返回首个匹配地址，未找到或参数无效返回 NULL
 */
PVOID FindGadget(SectionInfo* sec, GadgetInfo* gi);
