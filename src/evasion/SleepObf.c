#include "SleepObf.h"
#include "Globals.h"
#include "Memory.h"

static BYTE g_KeyBytes[16] = {
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55
};
static USTRING g_Key = { 16, 16, g_KeyBytes };

static VOID NTAPI EventSet(PVOID Parameter, BOOLEAN TimerOrWaitFired) {
    (VOID)TimerOrWaitFired;
    API.NtSetEvent(Parameter, NULL);
}

VOID SleepObf(DWORD time) {
    if (time < 100) {
        return;
    }

    CONTEXT OriginCtx = { 0 };
    CONTEXT ProtRW    = { 0 };
    CONTEXT Encode    = { 0 };
    CONTEXT ToSleep   = { 0 };
    CONTEXT Decode    = { 0 };
    CONTEXT ProtRX    = { 0 };
    CONTEXT Awaking   = { 0 };

    /* 创建 Timer 队列与同步事件 */
    HANDLE hTimerQueue = NULL;
    HANDLE EvtWait     = NULL;
    HANDLE EvtAwake    = NULL;

    if (NT_SUCCESS(API.RtlCreateTimerQueue(&hTimerQueue))) {
        if (NT_SUCCESS(API.NtCreateEvent(&EvtWait, 0x1F0003, NULL, NotificationEvent, FALSE)) &&
            NT_SUCCESS(API.NtCreateEvent(&EvtAwake, 0x1F0003, NULL, NotificationEvent, FALSE))) {
            HANDLE hTimer[8] = { 0 };
            if (NT_SUCCESS(API.RtlCreateTimer(hTimerQueue, &hTimer[0], (WAITORTIMERCALLBACK)(PVOID)API.RtlCaptureContext, &OriginCtx, 0, 0, 0x00000020))) {
                API.RtlCreateTimer(hTimerQueue, &hTimer[1], EventSet, EvtWait, 50, 0, 0x0000000C);

                API.WaitForSingleObjectEx(EvtWait, 0xFFFFFFFF, FALSE);

                OriginCtx.Rsp -= 8;

                /* 开始布置睡眠混淆 */
                MemCopy(&ProtRW, &OriginCtx, sizeof(CONTEXT));
                MemCopy(&Encode, &OriginCtx, sizeof(CONTEXT));
                MemCopy(&ToSleep, &OriginCtx, sizeof(CONTEXT));
                MemCopy(&Decode, &OriginCtx, sizeof(CONTEXT));
                MemCopy(&ProtRX, &OriginCtx, sizeof(CONTEXT));
                MemCopy(&Awaking, &OriginCtx, sizeof(CONTEXT));

                DWORD ProtVal = 0;
                ProtRW.Rip = (DWORD64)API.VirtualProtect;
                ProtRW.Rcx = (DWORD64)Text.addr;
                ProtRW.Rdx = Text.size;
                ProtRW.R8  = PAGE_READWRITE;
                ProtRW.R9  = (DWORD64)&ProtVal;

                USTRING t = { Text.size, Text.size, Text.addr };

                Encode.Rip = (DWORD64)API.SystemFunction032;
                Encode.Rcx = (DWORD64)&t;
                Encode.Rdx = (DWORD64)&g_Key;

                ToSleep.Rip = (DWORD64)API.WaitForSingleObjectEx;
                ToSleep.Rcx = (DWORD64)(LONG_PTR)-1;
                ToSleep.Rdx = time;
                ToSleep.R8  = FALSE;

                Decode.Rip = (DWORD64)API.SystemFunction032;
                Decode.Rcx = (DWORD64)&t;
                Decode.Rdx = (DWORD64)&g_Key;

                ProtRX.Rip = (DWORD64)API.VirtualProtect;
                ProtRX.Rcx = (DWORD64)Text.addr;
                ProtRX.Rdx = Text.size;
                ProtRX.R8  = PAGE_EXECUTE_READ;
                ProtRX.R9  = (DWORD64)&ProtVal;

                Awaking.Rip = (DWORD64)API.NtSetEvent;
                Awaking.Rcx = (DWORD64)EvtAwake;
                Awaking.Rdx = 0;

                /* 使用 NtContinue 来触发各种任务 */
                API.RtlCreateTimer(hTimerQueue, &hTimer[2], (WAITORTIMERCALLBACK)(PVOID)API.NtContinue, &ProtRW,  100, 0, 0x00000020);
                API.RtlCreateTimer(hTimerQueue, &hTimer[3], (WAITORTIMERCALLBACK)(PVOID)API.NtContinue, &Encode,  200, 0, 0x00000020);
                API.RtlCreateTimer(hTimerQueue, &hTimer[4], (WAITORTIMERCALLBACK)(PVOID)API.NtContinue, &ToSleep, 300, 0, 0x00000020);
                API.RtlCreateTimer(hTimerQueue, &hTimer[5], (WAITORTIMERCALLBACK)(PVOID)API.NtContinue, &Decode,  400, 0, 0x00000020);
                API.RtlCreateTimer(hTimerQueue, &hTimer[6], (WAITORTIMERCALLBACK)(PVOID)API.NtContinue, &ProtRX,  500, 0, 0x00000020);
                API.RtlCreateTimer(hTimerQueue, &hTimer[7], (WAITORTIMERCALLBACK)(PVOID)API.NtContinue, &Awaking, 600, 0, 0x00000020);

                /* 等待任务完成 */
                API.WaitForSingleObjectEx(EvtAwake, 0xFFFFFFFF, FALSE);
            }

            if (EvtWait) {
                API.NtClose(EvtWait);
                EvtWait = NULL;
            }
            if (EvtAwake) {
                API.NtClose(EvtAwake);
                EvtAwake = NULL;
            }
        }

        if (hTimerQueue) {
            API.RtlDeleteTimerQueueEx(hTimerQueue, (HANDLE)(LONG_PTR)-1);
            hTimerQueue = NULL;
        }
    }
}
