#pragma once

#include "WinTypes.h"

/* ==================== 负载与注入接口 ==================== */

/** @brief 内存负载描述结构 */
typedef struct _ShellCode {
    DWORD len;  /* 负载字节长度 */
    PBYTE code; /* 负载缓冲区指针 */
} ShellCode;

/**
 * @brief 通过 NT 进程/内存/线程原语向目标进程写入负载并创建远程线程
 *
 * @param[in]  pid  目标进程 PID
 * @param[in]  sc   负载描述结构指针
 *
 * @return bool  成功创建远程线程返回 true，否则返回 false
 */
bool RemoteThreadInject(DWORD pid, ShellCode* sc);
