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
typedef ULONG               LOGICAL;
typedef LOGICAL*            PLOGICAL;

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

/* 128 位浮点/向量寄存器结构 (用于保存 XMM 寄存器，必须 16 字节对齐) */
#ifdef _MSC_VER
typedef struct __declspec(align(16)) _M128A {
#else
typedef struct __attribute__((aligned(16))) _M128A {
#endif
    ULONGLONG Low;
    LONGLONG  High;
} M128A, *PM128A;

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

/* ==================== PE32+ / PEB / LDR 最小ABI定义 ==================== */
#define IMAGE_DOS_SIGNATURE            0x5A4DU
#define IMAGE_NT_SIGNATURE             0x00004550U
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC  0x020BU
#define IMAGE_DIRECTORY_ENTRY_EXPORT   0U
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION 3U
#define IMAGE_SIZEOF_SHORT_NAME        8U

typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY* Flink;
    struct _LIST_ENTRY* Blink;
} LIST_ENTRY, *PLIST_ENTRY;

typedef struct _IMAGE_DOS_HEADER {
    WORD  e_magic;
    BYTE  e_pad[58];
    DWORD e_lfanew;
} IMAGE_DOS_HEADER, *PIMAGE_DOS_HEADER;

typedef struct _IMAGE_FILE_HEADER {
    WORD  Machine;
    WORD  NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD  SizeOfOptionalHeader;
    WORD  Characteristics;
} IMAGE_FILE_HEADER, *PIMAGE_FILE_HEADER;

typedef struct _IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress;
    DWORD Size;
} IMAGE_DATA_DIRECTORY, *PIMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_OPTIONAL_HEADER64 {
    WORD                 Magic;
    BYTE                 MajorLinkerVersion;
    BYTE                 MinorLinkerVersion;
    DWORD                SizeOfCode;
    DWORD                SizeOfInitializedData;
    DWORD                SizeOfUninitializedData;
    DWORD                AddressOfEntryPoint;
    DWORD                BaseOfCode;
    ULONGLONG            ImageBase;
    DWORD                SectionAlignment;
    DWORD                FileAlignment;
    WORD                 MajorOperatingSystemVersion;
    WORD                 MinorOperatingSystemVersion;
    WORD                 MajorImageVersion;
    WORD                 MinorImageVersion;
    WORD                 MajorSubsystemVersion;
    WORD                 MinorSubsystemVersion;
    DWORD                Win32VersionValue;
    DWORD                SizeOfImage;
    DWORD                SizeOfHeaders;
    DWORD                CheckSum;
    WORD                 Subsystem;
    WORD                 DllCharacteristics;
    ULONGLONG            SizeOfStackReserve;
    ULONGLONG            SizeOfStackCommit;
    ULONGLONG            SizeOfHeapReserve;
    ULONGLONG            SizeOfHeapCommit;
    DWORD                LoaderFlags;
    DWORD                NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER64, *PIMAGE_OPTIONAL_HEADER64;

typedef struct _IMAGE_NT_HEADERS64 {
    DWORD                   Signature;
    IMAGE_FILE_HEADER       FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64, *PIMAGE_NT_HEADERS64;

typedef struct _IMAGE_SECTION_HEADER {
    BYTE  Name[IMAGE_SIZEOF_SHORT_NAME];
    union {
        DWORD PhysicalAddress;
        DWORD VirtualSize;
    } Misc;
    DWORD VirtualAddress;
    DWORD SizeOfRawData;
    DWORD PointerToRawData;
    DWORD PointerToRelocations;
    DWORD PointerToLinenumbers;
    WORD  NumberOfRelocations;
    WORD  NumberOfLinenumbers;
    DWORD Characteristics;
} IMAGE_SECTION_HEADER, *PIMAGE_SECTION_HEADER;

typedef struct _IMAGE_EXPORT_DIRECTORY {
    DWORD Characteristics;
    DWORD TimeDateStamp;
    WORD  MajorVersion;
    WORD  MinorVersion;
    DWORD Name;
    DWORD Base;
    DWORD NumberOfFunctions;
    DWORD NumberOfNames;
    DWORD AddressOfFunctions;
    DWORD AddressOfNames;
    DWORD AddressOfNameOrdinals;
} IMAGE_EXPORT_DIRECTORY, *PIMAGE_EXPORT_DIRECTORY;

typedef struct _PEB_LDR_DATA {
    ULONG      Length;
    BOOLEAN    Initialized;
    BYTE       Reserved0[3];
    HANDLE     SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} PEB_LDR_DATA, *PPEB_LDR_DATA;

typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} LDR_DATA_TABLE_ENTRY, *PLDR_DATA_TABLE_ENTRY;

typedef struct _PEB {
    BOOLEAN       InheritedAddressSpace;
    BOOLEAN       ReadImageFileExecOptions;
    BOOLEAN       BeingDebugged;
    BOOLEAN       BitField;
    BYTE          Padding0[4];
    HANDLE        Mutant;
    PVOID         ImageBaseAddress;
    PPEB_LDR_DATA Ldr;
} PEB, *PPEB;

/* 关键 Win64 ABI 布局静态断言 */
_Static_assert(_Alignof(M128A) == 16, "M128A must be 16-byte aligned");
_Static_assert(_Alignof(CONTEXT) == 16, "CONTEXT must be 16-byte aligned");
_Static_assert(sizeof(CONTEXT) == 1232, "CONTEXT size mismatch for x64 Windows");
_Static_assert(offsetof(IMAGE_DOS_HEADER, e_lfanew) == 0x3C, "IMAGE_DOS_HEADER.e_lfanew offset mismatch");
_Static_assert(sizeof(IMAGE_FILE_HEADER) == 0x14, "IMAGE_FILE_HEADER size mismatch");
_Static_assert(offsetof(IMAGE_OPTIONAL_HEADER64, SizeOfImage) == 0x38, "SizeOfImage offset mismatch");
_Static_assert(offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) == 0x70, "DataDirectory offset mismatch");
_Static_assert(offsetof(IMAGE_NT_HEADERS64, OptionalHeader) == 0x18, "OptionalHeader offset mismatch");
_Static_assert(sizeof(IMAGE_SECTION_HEADER) == 0x28, "IMAGE_SECTION_HEADER size mismatch");
_Static_assert(sizeof(IMAGE_EXPORT_DIRECTORY) == 0x28, "IMAGE_EXPORT_DIRECTORY size mismatch");
_Static_assert(offsetof(PEB, ImageBaseAddress) == 0x10, "PEB.ImageBaseAddress offset mismatch");
_Static_assert(offsetof(PEB, Ldr) == 0x18, "PEB.Ldr offset mismatch");
_Static_assert(offsetof(PEB_LDR_DATA, InLoadOrderModuleList) == 0x10, "InLoadOrderModuleList offset mismatch");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY, DllBase) == 0x30, "LDR_DATA_TABLE_ENTRY.DllBase offset mismatch");
_Static_assert(offsetof(LDR_DATA_TABLE_ENTRY, BaseDllName) == 0x58, "LDR_DATA_TABLE_ENTRY.BaseDllName offset mismatch");

/* ==================== PE 异常目录与 x64 栈展开结构 ==================== */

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

static const ACCESS_MASK PROCESS_CREATE_THREAD     = 0x0002;
static const ACCESS_MASK PROCESS_DUP_HANDLE        = 0x0040;
static const ACCESS_MASK PROCESS_VM_OPERATION      = 0x0008;
static const ACCESS_MASK PROCESS_VM_WRITE          = 0x0020;
static const ACCESS_MASK PROCESS_QUERY_INFORMATION = 0x0400;
static const ACCESS_MASK IO_COMPLETION_MODIFY_STATE = 0x0002;

static const ACCESS_MASK THREAD_ALL_ACCESS     = 0x001FFFFF;
static const ACCESS_MASK THREAD_SET_CONTEXT    = 0x0010;

static const ULONG DUPLICATE_SAME_ACCESS       = 0x00000002;

static const DWORD CREATE_SUSPENDED            = 0x00000004;
static const DWORD CREATE_NO_WINDOW            = 0x08000000;

static const DWORD WAIT_OBJECT_0               = 0x00000000;
static const DWORD WAIT_TIMEOUT                = 0x00000102;

static const NTSTATUS STATUS_INFO_LENGTH_MISMATCH = ((NTSTATUS)0xC0000004L);
static const NTSTATUS STATUS_BUFFER_TOO_SMALL      = ((NTSTATUS)0xC0000023L);
static const NTSTATUS STATUS_BUFFER_OVERFLOW       = ((NTSTATUS)0x80000005L);
static const NTSTATUS STATUS_USER_APC              = ((NTSTATUS)0x000000C0L);
static const NTSTATUS STATUS_TIMEOUT               = ((NTSTATUS)0x00000102L);

static const ULONG ProcessHandleInformation = 51U;
static const ULONG ObjectTypeInformation    = 2U;

/* ==================== 进程创建与系统信息结构 ==================== */
typedef struct _STARTUPINFOW {
    DWORD  cb;
    LPWSTR lpReserved;
    LPWSTR lpDesktop;
    LPWSTR lpTitle;
    DWORD  dwX;
    DWORD  dwY;
    DWORD  dwXSize;
    DWORD  dwYSize;
    DWORD  dwXCountChars;
    DWORD  dwYCountChars;
    DWORD  dwFillAttribute;
    DWORD  dwFlags;
    WORD   wShowWindow;
    WORD   cbReserved2;
    PBYTE  lpReserved2;
    HANDLE hStdInput;
    HANDLE hStdOutput;
    HANDLE hStdError;
} STARTUPINFOW, *LPSTARTUPINFOW;

typedef struct _PROCESS_INFORMATION {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD  dwProcessId;
    DWORD  dwThreadId;
} PROCESS_INFORMATION, *LPPROCESS_INFORMATION;

typedef struct _SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG         WaitTime;
    PVOID         StartAddress;
    CLIENT_ID     ClientId;
    LONG          Priority;
    LONG          BasePriority;
    ULONG         ContextSwitches;
    ULONG         ThreadState;
    ULONG         WaitReason;
} SYSTEM_THREAD_INFORMATION, *PSYSTEM_THREAD_INFORMATION;

typedef struct _SYSTEM_PROCESS_INFORMATION {
    ULONG                     NextEntryOffset;
    ULONG                     NumberOfThreads;
    BYTE                      Reserved1[48];
    UNICODE_STRING            ImageName;
    LONG                      BasePriority;
    HANDLE                    UniqueProcessId;
    PVOID                     Reserved2;
    ULONG                     HandleCount;
    ULONG                     SessionId;
    PVOID                     Reserved3;
    SIZE_T                    PeakVirtualSize;
    SIZE_T                    VirtualSize;
    ULONG                     Reserved4;
    SIZE_T                    PeakWorkingSetSize;
    SIZE_T                    WorkingSetSize;
    PVOID                     Reserved5;
    SIZE_T                    QuotaPagedPoolUsage;
    PVOID                     Reserved6;
    SIZE_T                    QuotaNonPagedPoolUsage;
    SIZE_T                    PagefileUsage;
    SIZE_T                    PeakPagefileUsage;
    SIZE_T                    PrivatePageCount;
    LARGE_INTEGER             Reserved7[6];
    SYSTEM_THREAD_INFORMATION Threads[1];
} SYSTEM_PROCESS_INFORMATION, *PSYSTEM_PROCESS_INFORMATION;

/* ==================== 句柄快照、对象类型与线程池结构 ==================== */
typedef struct _GENERIC_MAPPING {
    ACCESS_MASK GenericRead;
    ACCESS_MASK GenericWrite;
    ACCESS_MASK GenericExecute;
    ACCESS_MASK GenericAll;
} GENERIC_MAPPING, *PGENERIC_MAPPING;

typedef struct _PROCESS_HANDLE_TABLE_ENTRY_INFO {
    HANDLE      HandleValue;
    ULONG_PTR   HandleCount;
    ULONG_PTR   PointerCount;
    ACCESS_MASK GrantedAccess;
    ULONG       ObjectTypeIndex;
    ULONG       HandleAttributes;
    ULONG       Reserved;
} PROCESS_HANDLE_TABLE_ENTRY_INFO, *PPROCESS_HANDLE_TABLE_ENTRY_INFO;

typedef struct _PROCESS_HANDLE_SNAPSHOT_INFORMATION {
    ULONG_PTR                       NumberOfHandles;
    ULONG_PTR                       Reserved;
    PROCESS_HANDLE_TABLE_ENTRY_INFO Handles[1];
} PROCESS_HANDLE_SNAPSHOT_INFORMATION, *PPROCESS_HANDLE_SNAPSHOT_INFORMATION;

typedef struct _OBJECT_TYPE_INFORMATION {
    UNICODE_STRING  TypeName;
    ULONG           TotalNumberOfObjects;
    ULONG           TotalNumberOfHandles;
    ULONG           TotalPagedPoolUsage;
    ULONG           TotalNonPagedPoolUsage;
    ULONG           TotalNamePoolUsage;
    ULONG           TotalHandleTableUsage;
    ULONG           HighWaterNumberOfObjects;
    ULONG           HighWaterNumberOfHandles;
    ULONG           HighWaterPagedPoolUsage;
    ULONG           HighWaterNonPagedPoolUsage;
    ULONG           HighWaterNamePoolUsage;
    ULONG           HighWaterHandleTableUsage;
    ULONG           InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG           ValidAccessMask;
    BOOLEAN         SecurityRequired;
    BOOLEAN         MaintainHandleCount;
    UCHAR           TypeIndex;
    CHAR            ReservedByte;
    ULONG           PoolType;
    ULONG           DefaultPagedPoolCharge;
    ULONG           DefaultNonPagedPoolCharge;
} OBJECT_TYPE_INFORMATION, *POBJECT_TYPE_INFORMATION;

typedef enum _WORKERFACTORYINFOCLASS {
    WorkerFactoryTimeout = 0,
    WorkerFactoryRetryTimeout = 1,
    WorkerFactoryIdleTimeout = 2,
    WorkerFactoryBindingCount = 3,
    WorkerFactoryThreadMinimum = 4,
    WorkerFactoryThreadMaximum = 5,
    WorkerFactoryPaused = 6,
    WorkerFactoryBasicInformation = 7,
    MaxWorkerFactoryInfoClass = 8
} WORKERFACTORYINFOCLASS;

typedef struct _WORKER_FACTORY_BASIC_INFORMATION {
    LARGE_INTEGER Timeout;
    LARGE_INTEGER RetryTimeout;
    LARGE_INTEGER IdleTimeout;
    BOOLEAN       Paused;
    BOOLEAN       TimerSet;
    BOOLEAN       QueuedToExWorker;
    BOOLEAN       MayCreate;
    BOOLEAN       CreateInProgress;
    BOOLEAN       InsertedIntoQueue;
    BOOLEAN       Shutdown;
    BYTE          Padding0;
    ULONG         BindingCount;
    ULONG         ThreadMinimum;
    ULONG         ThreadMaximum;
    ULONG         PendingWorkerCount;
    ULONG         WaitingWorkerCount;
    ULONG         TotalWorkerCount;
    ULONG         ReleaseCount;
    BYTE          Padding1[4];
    LONGLONG      InfiniteWaitGoal;
    PVOID         StartRoutine;
    PVOID         StartParameter;
    HANDLE        ProcessId;
    SIZE_T        StackReserve;
    SIZE_T        StackCommit;
    NTSTATUS      LastThreadCreationStatus;
    BYTE          Padding2[4];
} WORKER_FACTORY_BASIC_INFORMATION, *PWORKER_FACTORY_BASIC_INFORMATION;

typedef struct _TP_WORK TP_WORK, *PTP_WORK;
typedef struct _TP_CALLBACK_INSTANCE TP_CALLBACK_INSTANCE, *PTP_CALLBACK_INSTANCE;
typedef struct _TP_CALLBACK_ENVIRON TP_CALLBACK_ENVIRON, *PTP_CALLBACK_ENVIRON;

typedef VOID (NTAPI* PTP_WORK_CALLBACK)(
    PTP_CALLBACK_INSTANCE Instance,
    PVOID                 Context,
    PTP_WORK              Work
);

typedef struct _TP_TASK {
    PVOID      Callbacks;
    ULONG      NumaNode;
    UCHAR      IdealProcessor;
    BYTE       Padding0[3];
    LIST_ENTRY PostGuardLinks;
} TP_TASK, *PTP_TASK;

typedef struct _TP_DIRECT {
    TP_TASK    Task;
    ULONG_PTR  Lock;
    LIST_ENTRY IoCompletionInformationList;
    PVOID      Callback;
    ULONG      NumaNode;
    UCHAR      IdealProcessor;
    BYTE       Padding0[3];
} TP_DIRECT, *PTP_DIRECT;

_Static_assert(sizeof(WORKER_FACTORY_BASIC_INFORMATION) == 0x78,
    "WORKER_FACTORY_BASIC_INFORMATION size mismatch for x64 Windows");
_Static_assert(offsetof(WORKER_FACTORY_BASIC_INFORMATION, StartRoutine) == 0x48,
    "WORKER_FACTORY_BASIC_INFORMATION.StartRoutine offset mismatch");
_Static_assert(offsetof(WORKER_FACTORY_BASIC_INFORMATION, StartParameter) == 0x50,
    "WORKER_FACTORY_BASIC_INFORMATION.StartParameter offset mismatch");
_Static_assert(sizeof(TP_TASK) == 0x20, "TP_TASK size mismatch for x64 Windows");
_Static_assert(sizeof(TP_DIRECT) == 0x48, "TP_DIRECT size mismatch for x64 Windows");
_Static_assert(offsetof(TP_DIRECT, Callback) == 0x38, "TP_DIRECT.Callback offset mismatch for x64 Windows");
