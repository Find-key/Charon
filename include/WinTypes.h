#pragma once

#include <intrin.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ==================== 调用约定宏 ==================== */
#ifndef WINAPI
#define WINAPI __stdcall
#endif

#ifndef NTAPI
#define NTAPI __stdcall
#endif

#ifndef CALLBACK
#define CALLBACK __stdcall
#endif

#ifndef TRUE
#define TRUE 1
#endif

#ifndef FALSE
#define FALSE 0
#endif

/* ==================== Windows 基础类型 (x64 LLP64) ==================== */
typedef void                VOID;
typedef VOID*               PVOID;
typedef PVOID               LPVOID;
typedef const VOID*         LPCVOID;

typedef int                 BOOL;
typedef BOOL*               PBOOL;
typedef BOOL*               LPBOOL;

typedef uint8_t             BOOLEAN;
typedef BOOLEAN*            PBOOLEAN;

typedef uint8_t             BYTE;
typedef BYTE*               PBYTE;
typedef BYTE*               LPBYTE;

typedef uint8_t             UCHAR;
typedef UCHAR*              PUCHAR;

typedef char                CHAR;
typedef CHAR*               PCHAR;
typedef CHAR*               PSTR;
typedef CHAR*               LPSTR;
typedef const CHAR*         PCSTR;
typedef const CHAR*         LPCSTR;

typedef wchar_t             WCHAR;
typedef WCHAR*              PWCHAR;
typedef WCHAR*              PWSTR;
typedef WCHAR*              LPWSTR;
typedef const WCHAR*        PCWSTR;
typedef const WCHAR*        LPCWSTR;

typedef int16_t             SHORT;
typedef SHORT*              PSHORT;

typedef uint16_t            USHORT;
typedef USHORT*             PUSHORT;

typedef uint16_t            WORD;
typedef WORD*               PWORD;
typedef WORD*               LPWORD;

typedef int32_t             INT;
typedef INT*                PINT;

typedef uint32_t            UINT;
typedef UINT*               PUINT;

typedef long                LONG;
typedef LONG*               PLONG;
typedef LONG*               LPLONG;

typedef unsigned long       ULONG;
typedef ULONG*              PULONG;

typedef unsigned long       DWORD;
typedef DWORD*              PDWORD;
typedef DWORD*              LPDWORD;

typedef int64_t             LONGLONG;
typedef LONGLONG*           PLONGLONG;

typedef uint64_t            ULONGLONG;
typedef ULONGLONG*          PULONGLONG;

typedef uint64_t            DWORD64;
typedef DWORD64*            PDWORD64;

typedef uint64_t            SIZE_T;
typedef SIZE_T*             PSIZE_T;

typedef uint64_t            ULONG_PTR;
typedef ULONG_PTR*          PULONG_PTR;
typedef int64_t             LONG_PTR;
typedef LONG_PTR*           PLONG_PTR;
typedef uint64_t            UINT_PTR;
typedef int64_t             INT_PTR;

typedef PVOID               HANDLE;
typedef HANDLE*             PHANDLE;
typedef PVOID               HMODULE;

typedef LONG                NTSTATUS;
typedef ULONG               ACCESS_MASK;

/* ==================== 内核与系统常用结构体 ==================== */
typedef union _LARGE_INTEGER {
    struct {
        DWORD LowPart;
        LONG  HighPart;
    };
    struct {
        DWORD LowPart;
        LONG  HighPart;
    } u;
    LONGLONG QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;

typedef enum _EVENT_TYPE {
    NotificationEvent,      /* 对应 Win32 的 Manual-Reset Event (手动重置) */
    SynchronizationEvent    /* 对应 Win32 的 Auto-Reset Event (自动重置) */
} EVENT_TYPE;

typedef struct _USTRING {
    DWORD  Length;
    DWORD  MaximumLength;
    PUCHAR Buffer;
} USTRING, *PUSTRING;

typedef struct _STRING {
    USHORT Length;
    USHORT MaximumLength;
    PCHAR  Buffer;
} STRING, *PSTRING, ANSI_STRING, *PANSI_STRING;

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _CLIENT_ID {
    HANDLE UniqueProcess;   /* 存放目标进程 PID */
    HANDLE UniqueThread;    /* 存放目标线程 TID（打开进程时填 NULL） */
} CLIENT_ID, *PCLIENT_ID;

typedef struct _OBJECT_ATTRIBUTES {
    ULONG           Length;
    HANDLE          RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

/* 128 位浮点/向量寄存器结构 (用于保存 XMM 寄存器) */
#pragma pack(push, 16)
typedef struct _M128A {
    ULONGLONG Low;
    LONGLONG  High;
} M128A, *PM128A;
#pragma pack(pop)

/* 扩展保存区域结构 (XSAVE / FXSAVE 兼容格式) */
typedef struct _XMM_SAVE_AREA32 {
    WORD  ControlWord;
    WORD  StatusWord;
    BYTE  TagWord;
    BYTE  Reserved1;
    WORD  ErrorOpcode;
    DWORD ErrorOffset;
    WORD  ErrorSelector;
    WORD  Reserved2;
    DWORD DataOffset;
    WORD  DataSelector;
    WORD  Reserved3;
    DWORD MxCsr;
    DWORD MxCsr_Mask;
    M128A FloatRegisters[8];
    M128A XmmRegisters[16];
    BYTE  Reserved4[96];
} XMM_SAVE_AREA32, *PXMM_SAVE_AREA32;

#ifdef _MSC_VER
typedef struct __declspec(align(16)) _CONTEXT {
#else
typedef struct __attribute__((aligned(16))) _CONTEXT {
#endif
    /* 寄存器参数区 (Home Addresses) */
    DWORD64 P1Home;
    DWORD64 P2Home;
    DWORD64 P3Home;
    DWORD64 P4Home;
    DWORD64 P5Home;
    DWORD64 P6Home;

    /* 控制标志 (指定哪些寄存器组有效) */
    DWORD ContextFlags;
    DWORD MxCsr;

    /* 段寄存器 */
    WORD  SegCs;
    WORD  SegDs;
    WORD  SegEs;
    WORD  SegFs;
    WORD  SegGs;
    WORD  SegSs;
    DWORD EFlags;

    /* 调试寄存器 */
    DWORD64 Dr0;
    DWORD64 Dr1;
    DWORD64 Dr2;
    DWORD64 Dr3;
    DWORD64 Dr6;
    DWORD64 Dr7;

    /* 通用整型寄存器 */
    DWORD64 Rax;
    DWORD64 Rcx;
    DWORD64 Rdx;
    DWORD64 Rbx;
    DWORD64 Rsp;
    DWORD64 Rbp;
    DWORD64 Rsi;
    DWORD64 Rdi;
    DWORD64 R8;
    DWORD64 R9;
    DWORD64 R10;
    DWORD64 R11;
    DWORD64 R12;
    DWORD64 R13;
    DWORD64 R14;
    DWORD64 R15;

    /* 程序计数器 */
    DWORD64 Rip;

    /* 浮点与 SIMD 寄存器状态 */
    union {
        XMM_SAVE_AREA32 FltSave;
        struct {
            M128A Header[2];
            M128A Legacy[8];
            M128A Xmm0;
            M128A Xmm1;
            M128A Xmm2;
            M128A Xmm3;
            M128A Xmm4;
            M128A Xmm5;
            M128A Xmm6;
            M128A Xmm7;
            M128A Xmm8;
            M128A Xmm9;
            M128A Xmm10;
            M128A Xmm11;
            M128A Xmm12;
            M128A Xmm13;
            M128A Xmm14;
            M128A Xmm15;
        } s;
    } DUMMYUNIONNAME;

    /* 向量寄存器 */
    M128A   VectorRegister[26];
    DWORD64 VectorControl;

    /* 特殊控制寄存器 */
    DWORD64 DebugControl;
    DWORD64 LastBranchToRip;
    DWORD64 LastBranchFromRip;
    DWORD64 LastExceptionToRip;
    DWORD64 LastExceptionFromRip;
} CONTEXT, *PCONTEXT;

#define CONTEXT_AMD64          0x00100000L
#define CONTEXT_CONTROL        (CONTEXT_AMD64 | 0x00000001L)
#define CONTEXT_INTEGER        (CONTEXT_AMD64 | 0x00000002L)
#define CONTEXT_SEGMENTS       (CONTEXT_AMD64 | 0x00000004L)
#define CONTEXT_FLOATING_POINT (CONTEXT_AMD64 | 0x00000008L)
#define CONTEXT_FULL           (CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT)

#define THREAD_CREATE_FLAGS_CREATE_SUSPENDED 0x00000001

typedef VOID (NTAPI* PKNORMAL_ROUTINE)(
    PVOID NormalContext,
    PVOID SystemArgument1,
    PVOID SystemArgument2
);

/* ==================== PE 异常目录与 x64 栈展开结构 ==================== */
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION 3

#define UWOP_PUSH_NONVOL     0
#define UWOP_ALLOC_LARGE     1
#define UWOP_ALLOC_SMALL     2
#define UWOP_SET_FPREG       3
#define UWOP_SAVE_NONVOL     4
#define UWOP_SAVE_NONVOL_FAR 5
#define UWOP_EPILOG          6
#define UWOP_SPARE_CODE      7
#define UWOP_SAVE_XMM128     8
#define UWOP_SAVE_XMM128_FAR 9
#define UWOP_PUSH_MACHFRAME  10

#define UNW_FLAG_NHANDLER    0x00
#define UNW_FLAG_EHANDLER    0x01
#define UNW_FLAG_UHANDLER    0x02
#define UNW_FLAG_CHAININFO   0x04

typedef struct _RUNTIME_FUNCTION {
    DWORD BeginAddress;
    DWORD EndAddress;
    DWORD UnwindData;
} RUNTIME_FUNCTION, *PRUNTIME_FUNCTION;

typedef union _UNWIND_CODE {
    struct {
        BYTE CodeOffset;
        BYTE UnwindOp : 4;
        BYTE OpInfo   : 4;
    };
    USHORT FrameOffset;
} UNWIND_CODE, *PUNWIND_CODE;

typedef struct _UNWIND_INFO {
    BYTE        Version       : 3;
    BYTE        Flags         : 5;
    BYTE        SizeOfProlog;
    BYTE        CountOfCodes;
    BYTE        FrameRegister : 4;
    BYTE        FrameOffset   : 4;
    UNWIND_CODE UnwindCode[1];
} UNWIND_INFO, *PUNWIND_INFO;

/* ==================== 回调类型 ==================== */
typedef VOID (NTAPI* WAITORTIMERCALLBACKFUNC)(
    PVOID   Parameter,
    BOOLEAN TimerOrWaitFired
);
typedef WAITORTIMERCALLBACKFUNC WAITORTIMERCALLBACK;

/* ==================== 内存与进程访问常量 ==================== */
static const DWORD PAGE_READWRITE         = 0x04;
static const DWORD PAGE_EXECUTE_READ      = 0x20;
static const DWORD PAGE_EXECUTE_READWRITE = 0x40;

static const DWORD MEM_COMMIT             = 0x1000;
static const DWORD MEM_RESERVE            = 0x2000;
static const DWORD MEM_RELEASE            = 0x8000;

static const ACCESS_MASK PROCESS_CREATE_THREAD = 0x0002;
static const ACCESS_MASK PROCESS_VM_OPERATION  = 0x0008;
static const ACCESS_MASK PROCESS_VM_WRITE      = 0x0020;

static const ACCESS_MASK THREAD_ALL_ACCESS     = 0x001FFFFF;
