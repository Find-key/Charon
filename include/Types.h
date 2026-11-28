#pragma once

#include <intrin.h>
#include <stdbool.h>

typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;

typedef unsigned long ULONG;
typedef void VOID;
typedef VOID* PVOID;
typedef unsigned long long SIZE_T;
typedef SIZE_T* PSIZE_T;

typedef uint32_t ACCESS_MASK;
typedef int NTSTATUS;
typedef void* HANDLE;
typedef HANDLE* PHANDLE;

typedef enum {
    NotificationEvent,      /* 对应 Win32 的 Manual-Reset Event (手动重置) */
    SynchronizationEvent    /* 对应 Win32 的 Auto-Reset Event (自动重置) */
} EVENT_TYPE;

typedef struct {
    uint32_t Length;
    uint32_t MaximumLength;
    uint8_t* Buffer;
} USTRING;

typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    uint8_t* Buffer;
} ANSI_STRING;

typedef struct _UNICODE_STRING{
    uint16_t Length;
    uint16_t MaximumLength;
    uint16_t* Buffer;
} UNICODE_STRING;

typedef struct _CLIENT_ID {
    void* UniqueProcess; // HANDLE: 8 字节 (x64)，存放目标进程 PID
    void* UniqueThread;  // HANDLE: 8 字节 (x64)，存放目标线程 TID（打开进程时填 NULL）
} CLIENT_ID,*PCLIENT_ID;

typedef struct _OBJECT_ATTRIBUTES {
    unsigned long            Length;                   // ULONG:  4 字节，结构体自身大小 (sizeof)
    void* RootDirectory;            // HANDLE: 8 字节 (x64)，根目录句柄，按 PID 打开时填 NULL
    struct _UNICODE_STRING* ObjectName;               // PUNICODE_STRING: 8 字节 (x64)，对象路径指针，按 PID 打开时填 NULL
    unsigned long            Attributes;               // ULONG:  4 字节，句柄属性标志（如 OBJ_INHERIT = 0x2）
    void* SecurityDescriptor;       // PVOID:  8 字节 (x64)，安全描述符指针，通常填 NULL
    void* SecurityQualityOfService; // PVOID:  8 字节 (x64)，QoS 指针，通常填 NULL
} OBJECT_ATTRIBUTES,*POBJECT_ATTRIBUTES;

// 128 位浮点/向量寄存器结构 (用于保存 XMM 寄存器)
#pragma pack(push, 16)
struct M128A {
    uint64_t  Low;
    long long High;
};
#pragma pack(pop)

// 扩展保存区域结构 (XSAVE / FXSAVE 兼容格式)
struct XMM_SAVE_AREA32 {
    uint16_t  ControlWord;
    uint16_t  StatusWord;
    uint8_t  TagWord;
    uint8_t  Reserved1;
    uint16_t  ErrorOpcode;
    uint32_t ErrorOffset;
    uint16_t  ErrorSelector;
    uint16_t  Reserved2;
    uint32_t DataOffset;
    uint16_t  DataSelector;
    uint16_t  Reserved3;
    uint32_t MxCsr;
    uint32_t MxCsr_Mask;
    struct M128A FloatRegisters[8];
    struct M128A XmmRegisters[16];
    uint8_t  Reserved4[96];
};

#ifdef _MSC_VER
struct __declspec(align(16)) CONTEXT {
#else
struct __attribute__((aligned(16))) CONTEXT {
#endif
    // 寄存器参数区 (Home Addresses)
    uint64_t P1Home;
    uint64_t P2Home;
    uint64_t P3Home;
    uint64_t P4Home;
    uint64_t P5Home;
    uint64_t P6Home;

    // 控制标志 (指定哪些寄存器组有效)
    uint32_t ContextFlags;
    uint32_t MxCsr;

    // 段寄存器
    uint16_t SegCs;
    uint16_t SegDs;
    uint16_t SegEs;
    uint16_t SegFs;
    uint16_t SegGs;
    uint16_t SegSs;
    uint32_t EFlags;

    // 调试寄存器
    uint64_t Dr0;
    uint64_t Dr1;
    uint64_t Dr2;
    uint64_t Dr3;
    uint64_t Dr6;
    uint64_t Dr7;

    // 通用整型寄存器
    uint64_t Rax;
    uint64_t Rcx;
    uint64_t Rdx;
    uint64_t Rbx;
    uint64_t Rsp;
    uint64_t Rbp;
    uint64_t Rsi;
    uint64_t Rdi;
    uint64_t R8;
    uint64_t R9;
    uint64_t R10;
    uint64_t R11;
    uint64_t R12;
    uint64_t R13;
    uint64_t R14;
    uint64_t R15;

    // 程序计数器
    uint64_t Rip;

    // 浮点与 SIMD 寄存器状态
    union {
        struct XMM_SAVE_AREA32 FltSave;
        struct {
            struct M128A Header[2];
            struct M128A Legacy[8];
            struct M128A Xmm0;
            struct M128A Xmm1;
            struct M128A Xmm2;
            struct M128A Xmm3;
            struct M128A Xmm4;
            struct M128A Xmm5;
            struct M128A Xmm6;
            struct M128A Xmm7;
            struct M128A Xmm8;
            struct M128A Xmm9;
            struct M128A Xmm10;
            struct M128A Xmm11;
            struct M128A Xmm12;
            struct M128A Xmm13;
            struct M128A Xmm14;
            struct M128A Xmm15;
        } s;
    } DUMMYUNIONNAME;

    // 向量寄存器
    struct M128A VectorRegister[26];
    uint64_t VectorControl;

    // 特殊控制寄存器
    uint64_t DebugControl;
    uint64_t LastBranchToRip;
    uint64_t LastBranchFromRip;
    uint64_t LastExceptionToRip;
    uint64_t LastExceptionFromRip;
};

















// 函数指针类型
typedef void(__stdcall* WAITORTIMERCALLBACK)(
    void* Parameter,
    unsigned char TimerOrWaitFired
    );

typedef int(__stdcall* pfnRtlCreateTimerQueue)(
    void** TimerQueueHandle
    );

typedef int(__stdcall* pfnRtlCreateTimer)(
    void* TimerQueue,
    void** NewTimer,
    WAITORTIMERCALLBACK Callback,
    void* Parameter,
    uint32_t DueTime,
    uint32_t Period,
    uint32_t Flags
    );

typedef int(__stdcall* pfnRtlDeleteTimerQueue)(
    void* TimerQueueHandle
    );

typedef void* (__stdcall* pfnCreateTimerQueue)(void);

typedef int(__stdcall* pfnCreateTimerQueueTimer)(
    void** phNewTimer,     // 输出参数：接收创建出的定时器句柄
    void* TimerQueue,     // 定时器队列句柄（NULL 表示使用默认进程队列）
    WAITORTIMERCALLBACK   Callback,       // 到期触发的回调函数指针
    void* Parameter,      // 传递给回调函数的上下文参数
    unsigned long         DueTime,        // 首次触发前的延迟时间（毫秒）
    unsigned long         Period,         // 后续周期触发间隔（毫秒；若为 0 则仅单次触发）
    unsigned long         Flags           // 控制执行策略的标志位（WT_*）
    );

typedef bool(__stdcall* pfnDeleteTimerQueueTimer)(
    void* TimerQueue,
    void* Timer,
    void* CompletionEvent
    );

typedef bool(__stdcall* pfnDeleteTimerQueue)(
    void* TimerQueue
    );

typedef void(__stdcall* pfnRtlCaptureContext)(
    struct CONTEXT* ContextRecord
    );

typedef uint32_t(__stdcall* pfnNtCreateEvent)(
    void** EventHandle,
    uint32_t            DesiredAccess,
    uint8_t* ObjectAttributes,
    EVENT_TYPE          EventType,
    bool                InitialState
    );

typedef int(__stdcall* pfnNtClose)(
    void* Handle
    );

typedef uint32_t(__stdcall* pfnWaitForSingleObjectEx)(
    void* hHandle,
    uint32_t    dwMilliseconds,
    bool        bAlertable
    );

typedef int(__stdcall* pfnNtSignalAndWaitForSingleObject)(
    void* SignalHandle,
    void* WaitHandle,
    bool          Alertable,
    uint64_t* Timeout
    );

typedef uint32_t(__stdcall* pfnNtSetEvent)(
    void* EventHandle,
    uint32_t* PreviousState
    );

typedef int(__stdcall* pfnNtAllocateVirtualMemory)(
    uint8_t* ProcessHandle,         // 目标进程句柄（自身进程传 (HANDLE)-1 或 NtCurrentProcess()）
    uint8_t** BaseAddress,           // 指向分配基址的指针（输入期望地址；若填 0 则由系统自动选取并写回实际地址）
    uint64_t     ZeroBits,              // 基地址的高位零比特数（通常传 0）
    uint64_t* RegionSize,            // 指向申请大小的指针（系统会自动向上对齐到页面大小，并写回实际分配大小）
    uint32_t     AllocationType,        // 分配类型：MEM_COMMIT (0x1000) | MEM_RESERVE (0x2000)
    uint32_t     Protect                // 内存保护属性：PAGE_READWRITE (0x04)、PAGE_EXECUTE_READWRITE (0x40) 等
    );

typedef int(__stdcall* pfnNtProtectVirtualMemory)(
    uint8_t* ProcessHandle,      // 目标进程句柄（当前进程传 (HANDLE)-1）
    uint8_t** BaseAddress,        // 指向需要修改属性的内存基地址的指针 (输入期望地址，输出按页对齐后的基址)
    uint64_t* RegionSize,         // 指向修改范围大小的指针 (输入期望大小，输出按页对齐后的大小)
    uint32_t    NewProtect,         // 新的保护属性（如 PAGE_EXECUTE_READ = 0x20）
    uint32_t* OldProtect          // 接收旧保护属性的变量指针（必须提供有效指针，否则触发崩溃）
    );

typedef int(__stdcall* pfnVirtualProtect)(
    void* lpAddress,
    uint64_t dwSize,
    uint32_t flNewProtect,
    uint32_t* lpflOldProtect
    );

typedef int(__stdcall* pfnNtFreeVirtualMemory)(
    void*           ProcessHandle,
    void**          BaseAddress,
    uint64_t*       RegionSize,
    uint32_t        FreeType
    );

typedef void(__stdcall* pfnSleep)(
    uint32_t dwMilliseconds
    );

typedef int(__stdcall* pfnNtContinue)(
    struct CONTEXT* ContextRecord,
    bool TestAlert
    );

typedef void(__stdcall* pfnRtlExitUserThread)(
    int ExitStatus
    );

typedef int(__stdcall* pfnRtlDeleteTimerQueueEx)(
    void* TimerQueue,
    void* CompletionEvent
    );

typedef int(__stdcall* pfnLdrGetProcedureAddress)(
    void* DllHandle,
    ANSI_STRING* ProcedureName,
    uint64_t        ProcedureNumber,
    void** ProcedureAddress
    );

typedef int(__stdcall* pfnLdrLoadDll)(
    uint16_t* PathToFile,
    uint64_t* DllCharacteristics,
    UNICODE_STRING* DllName,
    void** DllHandle
    );

typedef NTSTATUS(__stdcall* pfnNtOpenProcess)(
    PHANDLE            ProcessHandle,
    ACCESS_MASK        DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    PCLIENT_ID         ClientId
    );

typedef NTSTATUS(__stdcall* pfnNtWriteVirtualMemory)(
    HANDLE  ProcessHandle,
    PVOID   BaseAddress,
    PVOID   Buffer,
    SIZE_T  NumberOfBytesToWrite,
    PSIZE_T NumberOfBytesWritten
    );

typedef NTSTATUS(__stdcall* pfnNtCreateThreadEx)(
    PHANDLE            ThreadHandle,
    ACCESS_MASK        DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    HANDLE             ProcessHandle,
    PVOID              StartRoutine,
    PVOID              Argument,
    ULONG              CreateFlags,
    SIZE_T             ZeroBits,
    SIZE_T             StackSize,
    SIZE_T             MaximumStackSize,
    PVOID              AttributeList     // 无需扩展属性时可直接声明为 PVOID 并传 NULL
    );


typedef struct {
    pfnNtCreateEvent NtCreateEvent;
    pfnNtSetEvent NtSetEvent;
    pfnNtClose NtClose;
    pfnNtAllocateVirtualMemory NtAllocateVirtualMemory;
    pfnNtProtectVirtualMemory NtProtectVirtualMemory;
    pfnNtFreeVirtualMemory NtFreeVirtualMemory;
    pfnNtContinue NtContinue;
    pfnNtSignalAndWaitForSingleObject NtSignalAndWaitForSingleObject;
    pfnNtOpenProcess NtOpenProcess;
    pfnNtWriteVirtualMemory NtWriteVirtualMemory;
    pfnNtCreateThreadEx NtCreateThreadEx;

    pfnVirtualProtect VirtualProtect;

    pfnSleep Sleep;

    pfnLdrLoadDll LdrLoadDll;
    pfnLdrGetProcedureAddress LdrGetProcedureAddress;


    pfnCreateTimerQueue CreateTimerQueue;
    pfnCreateTimerQueueTimer CreateTimerQueueTimer;

    pfnWaitForSingleObjectEx WaitForSingleObjectEx;
    pfnRtlCreateTimer RtlCreateTimer;
    pfnRtlCreateTimerQueue RtlCreateTimerQueue;
    pfnRtlDeleteTimerQueue RtlDeleteTimerQueue;
    pfnRtlDeleteTimerQueueEx RtlDeleteTimerQueueEx;
    pfnRtlCaptureContext RtlCaptureContext;
    pfnRtlExitUserThread RtlExitUserThread;
} WIN_API;