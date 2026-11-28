#pragma once

#include "WinTypes.h"

typedef struct _SectionInfo {
    PBYTE addr;
    DWORD size;
} SectionInfo;

VOID    PLIInit(VOID);
HMODULE GetDLLBaseAddrByName(PCSTR dllname);
HMODULE GetDLLBaseAddrByHash(DWORD64 hash);
PVOID   GetFuncAddrByName(HMODULE dll, PCSTR funcname);
PVOID   GetFuncAddrByHash(HMODULE dll, DWORD64 hash);
PVOID   GetFuncAddrByOrdinal(HMODULE dll, ULONG ordinal);
bool    GetSectionAddrByName(PVOID img, PCSTR name, SectionInfo* sec);
