#pragma once

#include "Common.h"
#include "PEBWalk.h"

typedef struct _GadgetInfo {
    DWORD   len;
    DWORD64 gadget;
} GadgetInfo;

static const DWORD PAGE_EXECUTE_READ      = 0x20;
static const DWORD PAGE_READWRITE         = 0x04;
static const DWORD PAGE_EXECUTE_READWRITE = 0x40;

static const DWORD MEM_COMMIT             = 0x1000;
static const DWORD MEM_RESERVE            = 0x2000;
static const DWORD MEM_RELEASE            = 0x8000;

PVOID MemAlloc(SIZE_T size);
bool  MemFree(PVOID* addr);
bool  MemChg(PVOID addr, SIZE_T size, DWORD perm);
VOID  MemCopy(PVOID taddr, LPCVOID oaddr, SIZE_T size);

PVOID FindGadget(SectionInfo* sec, GadgetInfo* gi);
