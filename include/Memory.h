#pragma once

#include "WinTypes.h"
#include "PEBWalk.h"

typedef struct _GadgetInfo {
    DWORD   len;
    DWORD64 gadget;
} GadgetInfo;

PVOID MemAlloc(SIZE_T size);
bool  MemFree(PVOID* addr);
bool  MemChg(PVOID addr, SIZE_T size, DWORD perm);
VOID  MemCopy(PVOID taddr, LPCVOID oaddr, SIZE_T size);

PVOID FindGadget(SectionInfo* sec, GadgetInfo* gi);
