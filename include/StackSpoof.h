#pragma once

#include "WinTypes.h"

/* ==================== 调用栈欺骗参数结构与函数类型 ==================== */

#define CHARON_SPOOF_MAX_ARGS  12
#define CHARON_SPOOF_POOL_SIZE 8

/** @brief ShadowCall 参数封装（最多传递 12 个整型/指针参数） */
typedef struct _Parameter {
    BYTE      NumberOfParameter;          /* 有效参数个数 (0..12) */
    ULONG_PTR Par[CHARON_SPOOF_MAX_ARGS]; /* 参数槽位数组 */
} Parameter;

/* 通用 0~6 参数函数指针类型 */
typedef ULONG_PTR (*func0)(VOID);
typedef ULONG_PTR (*func1)(ULONG_PTR p1);
typedef ULONG_PTR (*func2)(ULONG_PTR p1, ULONG_PTR p2);
typedef ULONG_PTR (*func3)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3);
typedef ULONG_PTR (*func4)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4);
typedef ULONG_PTR (*func5)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4, ULONG_PTR p5);
typedef ULONG_PTR (*func6)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4, ULONG_PTR p5, ULONG_PTR p6);

/* ==================== 调用栈欺骗配置结构 ==================== */

/** @brief 单个合法系统调用栈帧描述符（固定 16 字节对齐） */
typedef struct _SPOOF_FRAME {
    PVOID RetAddr;   /* +0x00: 合法 call 后返回地址 */
    DWORD FrameSize; /* +0x08: UNWIND_INFO 计算的栈帧大小 */
} SPOOF_FRAME;

/** @brief Moonwalk 合成栈帧配置（供 StackSpoof.S 通过 .extern 引用，字段偏移固定） */
typedef struct _SPOOF_CONFIG {
    PVOID       GadJmpRbx;                        /* +0x00: ntdll .text 内 jmp qword ptr [rbx] 地址 */
    DWORD       GadFrameSize;                     /* +0x08: Frame 0（GadJmpRbx 所在函数）栈帧大小 */
    PVOID       Frame1RetAddr;                    /* +0x10: 默认中间合法系统函数 call 后返回地址 */
    DWORD       Frame1Size;                       /* +0x18: 默认 Frame 1 栈帧大小 */
    PVOID       BaseThreadRet;                    /* +0x20: kernel32!BaseThreadInitThunk 内 call 后返回地址 */
    DWORD       BaseThreadSize;                   /* +0x28: BaseThreadInitThunk 栈帧大小 */
    PVOID       RtlThreadRet;                     /* +0x30: ntdll!RtlUserThreadStart 内 call 后返回地址 */
    DWORD       RtlThreadSize;                    /* +0x38: RtlUserThreadStart 栈帧大小 */
    DWORD       Reserved;                         /* +0x3C: 对齐填充，确保 Frame1PoolCount 位于 +0x40 */
    DWORD       Frame1PoolCount;                  /* +0x40: 候选中间帧数量 (1..CHARON_SPOOF_POOL_SIZE) */
    DWORD       Reserved2;                        /* +0x44: 对齐填充，确保 Frame1Pool 8 字节对齐于 +0x48 */
    SPOOF_FRAME Frame1Pool[CHARON_SPOOF_POOL_SIZE]; /* +0x48: 候选中间帧池（每项 16 字节） */
    PVOID       SleepRetGadget;                   /* +0xC8: ntdll .text 内 add rsp, N; ret 帧地址 */
    DWORD       SleepFrameSize;                   /* +0xD0: SleepRetGadget 对应栈帧大小 (>= 0x28) */
} SPOOF_CONFIG;

extern SPOOF_CONFIG g_SpoofConfig;

/* ==================== 调用栈欺骗接口 ==================== */

/**
 * @brief 初始化 Moonwalk 合成栈帧配置（解析系统模块 .pdata / UNWIND_INFO）
 *
 * @return BOOL  全部合成帧与 Gadget 解析成功返回 TRUE，否则返回 FALSE
 */
BOOL InitSpoofConfig(VOID);

/**
 * @brief 通过 Moonwalk 合成调用栈与 jmp qword ptr [rbx] gadget 调用目标函数
 *
 * @param[in]  func  目标函数指针
 * @param[in]  para  参数封装结构指针（可为 NULL；支持 0~12 个参数映射，含第 5~12 栈参数）
 *
 * @return ULONG_PTR  目标函数的返回值；若 func 为 NULL 或初始化失败则返回 0
 */
ULONG_PTR ShadowCall(PVOID func, Parameter* para);

/**
 * @brief 初始化并返回 ntdll .text 节中的 jmp qword ptr [rbx] gadget 地址
 *
 * @return PVOID  成功返回 gadget 地址，失败返回 NULL
 */
PVOID InitSpoofGadget(VOID);

/**
 * @brief 解析指定 PE 映像内的 RUNTIME_FUNCTION / UNWIND_INFO（含间接记录与 CHAININFO）计算静态栈帧大小
 *
 * @param[in]   modBase       模块映像基址
 * @param[in]   imageSize     模块 SizeOfImage（用于全部指针与展开码边界校验）
 * @param[in]   rf            目标 RUNTIME_FUNCTION 指针
 * @param[out]  outFrameSize  输出对齐后的栈帧大小（满足 (size & 0xF) == 8）
 * @param[out]  outPrologSize 可选输出首段 UNWIND_INFO 的 SizeOfProlog
 *
 * @return BOOL  校验并解析成功返回 TRUE，否则返回 FALSE
 */
BOOL CalcUnwindFrameSizeBounded(
    PBYTE             modBase,
    DWORD             imageSize,
    PRUNTIME_FUNCTION rf,
    DWORD*            outFrameSize,
    BYTE*             outPrologSize);
