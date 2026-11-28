#pragma once

#include "WinTypes.h"

/* ==================== 调用栈欺骗参数结构与函数类型 ==================== */

/** @brief ShadowCall 参数封装（最多传递 6 个整型/指针参数） */
typedef struct _Parameter {
    BYTE      NumberOfParameter; /* 有效参数个数 */
    ULONG_PTR Par[6];            /* 参数槽位数组 */
} Parameter;

/* 通用 0~6 参数函数指针类型 */
typedef ULONG_PTR (*func0)(VOID);
typedef ULONG_PTR (*func1)(ULONG_PTR p1);
typedef ULONG_PTR (*func2)(ULONG_PTR p1, ULONG_PTR p2);
typedef ULONG_PTR (*func3)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3);
typedef ULONG_PTR (*func4)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4);
typedef ULONG_PTR (*func5)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4, ULONG_PTR p5);
typedef ULONG_PTR (*func6)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4, ULONG_PTR p5, ULONG_PTR p6);

/* ==================== 调用栈欺骗接口 ==================== */

/**
 * @brief 通过 ntdll 中的 jmp qword ptr [rbx] gadget 间接调用目标函数
 *
 * @param[in]  func  目标函数指针
 * @param[in]  para  参数封装结构指针（当前汇编存根映射前 4 个寄存器参数）
 *
 * @return ULONG_PTR  目标函数的返回值；若未找到 gadget 则返回 0
 */
ULONG_PTR ShadowCall(PVOID func, Parameter* para);

/**
 * @brief 在 ntdll .text 节中搜索并缓存 jmp qword ptr [rbx] gadget 地址
 *
 * @return PVOID  成功返回 gadget 地址，失败返回 NULL
 */
PVOID InitSpoofGadget(VOID);
