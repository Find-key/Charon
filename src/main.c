#include "PEBWalk.h"
#include "Syscalls.h"
#include "Globals.h"
#include "Test.h"

void Init() {
	PLIInit();

	pNtdll = GetDLLBaseAddrByName("ntdll.dll");
	pKernel32 = GetDLLBaseAddrByName("kernel32.dll");

	ResolveByName(CreateTimerQueue, pKernel32);
	ResolveByName(CreateTimerQueueTimer, pKernel32);
	ResolveByName(WaitForSingleObjectEx, pKernel32);
	ResolveByName(VirtualProtect, pKernel32);
	ResolveByName(Sleep, pKernel32);

	ResolveByName(NtCreateEvent, pNtdll);
	ResolveByName(RtlCaptureContext, pNtdll);
	ResolveByName(NtAllocateVirtualMemory, pNtdll);
	ResolveByName(NtProtectVirtualMemory, pNtdll);
	ResolveByName(NtSetEvent, pNtdll);
	ResolveByName(RtlCreateTimerQueue, pNtdll);
	ResolveByName(RtlCreateTimer, pNtdll);
	ResolveByName(RtlDeleteTimerQueueEx, pNtdll);
	ResolveByName(NtContinue, pNtdll);
	ResolveByName(RtlDeleteTimerQueue, pNtdll);
	ResolveByName(NtClose, pNtdll);
	ResolveByName(NtFreeVirtualMemory, pNtdll);
	ResolveByName(NtSignalAndWaitForSingleObject, pNtdll);
	ResolveByName(RtlExitUserThread, pNtdll);
	ResolveByName(LdrLoadDll, pNtdll);
	ResolveByName(LdrGetProcedureAddress, pNtdll);
	ResolveByName(NtOpenProcess, pNtdll);
	ResolveByName(NtWriteVirtualMemory, pNtdll);
	ResolveByName(NtCreateThreadEx, pNtdll);

	SysInit();
}

int main() {
	Init();

	return Test();
}