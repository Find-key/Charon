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

/**
 * @brief 通过 NtQuerySystemInformation 枚举目标进程线程并投递用户态 APC（NtQueueApcThread）
 *
 * @param[in]  pid  目标进程 PID
 * @param[in]  sc   负载描述结构指针
 *
 * @return bool  成功向至少一个目标线程投递 APC 返回 true，否则返回 false
 */
bool ApcInject(DWORD pid, ShellCode* sc);

/**
 * @brief 通过 CreateProcessW(CREATE_SUSPENDED) + NtQueueApcThread + NtResumeThread 执行 EarlyBird APC 注入
 *
 * @param[in]  targetPath  待挂起启动的目标可执行文件宽字符串路径
 * @param[in]  sc          负载描述结构指针
 *
 * @return bool  成功投递 APC 并恢复主线程返回 true，否则返回 false
 */
bool EarlyBirdApcInject(LPCWSTR targetPath, ShellCode* sc);
