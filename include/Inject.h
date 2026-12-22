#pragma once

#include "WinTypes.h"

/* ==================== 负载与注入接口 ==================== */

/** @brief 内存负载描述结构 */
typedef struct _ShellCode {
    DWORD len;  /* 负载字节长度 */
    PBYTE code; /* 负载缓冲区指针 */
} ShellCode;

/**
 * @brief 向调用方已打开的进程写入负载并创建远程线程
 *
 * @details 不打开也不关闭目标进程句柄，所有权始终归调用方。hProcess 至少需具备
 *          PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE 权限。
 *          返回 true 仅表示远程线程已创建，不保证负载已执行完毕，调用方应通过目标内的
 *          可观测副作用（如退出码或标记）验证执行结果。
 *
 * @param[in]  hProcess  目标进程句柄（由调用方持有并负责关闭）
 * @param[in]  sc        负载描述结构指针
 *
 * @return bool  成功创建远程线程返回 true，否则返回 false（调用方句柄不受影响）
 */
bool RemoteThreadInject(HANDLE hProcess, ShellCode* sc);

/**
 * @brief 通过 NtGetNextThread 基于进程句柄枚举线程并投递用户态 APC（NtQueueApcThread）
 *
 * @details 线程枚举直接以 hProcess 为起点（每次返回的线程句柄用 THREAD_SET_CONTEXT 打开），
 *          不再按 PID/TID 重新打开目标，避免 PID/TID 复用导致的身份竞态。hProcess 至少需具备
 *          PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION 权限。
 *          不关闭调用方传入的句柄。向枚举到的所有线程排队 APC；若多个线程同时进入 alertable
 *          等待，负载可能被执行多次。
 *
 * @param[in]  hProcess  目标进程句柄（由调用方持有并负责关闭）
 * @param[in]  sc        负载描述结构指针
 *
 * @return bool  成功向至少一个目标线程投递 APC 返回 true，否则返回 false；
 *               true 不保证 APC 已被执行，调用方句柄不受影响
 */
bool ApcInject(HANDLE hProcess, ShellCode* sc);

/** @brief EarlyBirdApcInject 内部复制命令行使用的缓冲区容量（WCHAR 数，含结尾 NUL） */
#define CHARON_INJECT_CMDLINE_CHARS 1024U

/**
 * @brief 通过 CreateProcessW(CREATE_SUSPENDED) + NtQueueApcThread + NtResumeThread 执行 EarlyBird APC 注入
 *
 * @details 先以 CREATE_SUSPENDED 创建目标进程并写入负载，再向尚未执行任何用户态代码的主线程
 *          排队 APC，最后恢复主线程。commandLine 会先复制到内部可变缓冲区，
 *          因此调用方可传入只读字符串；piOut 中的句柄在成功返回后保持打开，由调用方负责
 *          等待退出、读取退出码并使用 NtClose 关闭；失败时不留下句柄且 piOut 清零。
 *
 * @param[in]  targetPath   待挂起启动的目标可执行文件宽字符串路径
 * @param[in]  commandLine  可选命令行宽字符串（可为 NULL；最长 CHARON_INJECT_CMDLINE_CHARS-1 个字符）
 * @param[in]  sc           负载描述结构指针
 * @param[out] piOut        成功时接收进程/线程句柄与 PID/TID 的输出结构指针
 *
 * @return bool  成功投递 APC 并恢复主线程返回 true（piOut 接收句柄），否则返回 false
 */
bool EarlyBirdApcInject(LPCWSTR targetPath, LPCWSTR commandLine, ShellCode* sc, PROCESS_INFORMATION* piOut);

/**
 * @brief PoolParty 变体 7（TP_DIRECT）：向目标已有线程池的 IoCompletion 投递伪造回调并执行负载
 *
 * @details 从 hProcess 对应的目标进程句柄表中查找 IoCompletion，以 NtDuplicateObject 复制到当前
 *          进程；随后在目标中写入 RX 负载，并分配 PAGE_READWRITE 的 TP_DIRECT（Callback 指向
 *          负载，KeyContext/ApcContext 指向该结构），最后用 NtSetIoCompletion 把伪造的
 *          TP_DIRECT 作为 KeyContext 排入目标线程池的完成端口。目标中已有线程池 Worker
 *          会通过正常线程池分发路径调用 Callback，不新建远程线程、不投递 APC。
 *          hProcess 至少需具备 PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION |
 *          PROCESS_VM_OPERATION | PROCESS_VM_WRITE 权限，且不归本函数关闭。目标自身必须
 *          已经初始化线程池并有 Worker 在该 IoCompletion 上等待（否则完成包只会排队）。
 *          返回 true 仅表示 NtSetIoCompletion 已成功排队，不保证负载执行完毕；成功时
 *          目标内的负载与 TP_DIRECT 会保留到目标结束（或由调用方自行回收），失败时本函数
 *          尽力释放本次写入的远程内存。本函数只复制并关闭自己取得的 IoCompletion 副本。
 *
 * @param[in]  hProcess  目标进程句柄（由调用方持有并负责关闭）
 * @param[in]  sc        负载描述结构指针
 *
 * @return bool  已在目标的线程池 IoCompletion 上排入伪造 TP_DIRECT 返回 true，否则返回 false
 */
bool PoolPartyTpDirectInject(HANDLE hProcess, ShellCode* sc);
