#pragma once

#include "WinTypes.h"

typedef struct _Parameter {
    BYTE      NumberOfParameter; /* 有效参数个数 */
    ULONG_PTR Par[6];            /* 参数，用数组储存 */
} Parameter;

typedef ULONG_PTR (*func0)(VOID);
typedef ULONG_PTR (*func1)(ULONG_PTR p1);
typedef ULONG_PTR (*func2)(ULONG_PTR p1, ULONG_PTR p2);
typedef ULONG_PTR (*func3)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3);
typedef ULONG_PTR (*func4)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4);
typedef ULONG_PTR (*func5)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4, ULONG_PTR p5);
typedef ULONG_PTR (*func6)(ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3, ULONG_PTR p4, ULONG_PTR p5, ULONG_PTR p6);

ULONG_PTR ShadowCall(PVOID func, Parameter* para);
PVOID     InitSpoofGadget(VOID);
