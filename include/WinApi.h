#pragma once

#include "WinTypes.h"

/* ==================== 动态模块与 API 表类型 ==================== */

/** @brief 受管动态模块索引（MOD_NTDLL 必须为 0） */
typedef enum _API_MODULE_ID {
    MOD_NTDLL = 0, /* 必须位于首位：后续模块的按需加载与转发解析依赖 ntdll 中的 Ldr* 接口 */
    MOD_KERNEL32,
    MOD_ADVAPI32,
    MOD_COUNT
} API_MODULE_ID;

#define CHARON_UNPACK_ARGS(...) __VA_ARGS__

/* 1. 展开所有动态 API 函数指针类型 (pfnXxx) */
#define API_ENTRY(mod, ret, cc, name, args) \
    typedef ret (cc* pfn##name)(CHARON_UNPACK_ARGS args);
#include "ApiTable.def"
#undef API_ENTRY

/* 2. 展开 WIN_API 结构体成员 */
typedef struct _WIN_API {
#define API_ENTRY(mod, ret, cc, name, args) \
    pfn##name name;
#include "ApiTable.def"
#undef API_ENTRY
} WIN_API;

/* ==================== 初始化接口 ==================== */

/**
 * @brief 初始化 PEB 遍历状态并按模块解析所有动态 API
 *
 * @return bool  全部必需模块与 API 解析成功返回 true，否则返回 false
 */
bool ApiInit(VOID);
