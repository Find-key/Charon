#pragma once

#include "WinTypes.h"

typedef struct _ShellCode {
    DWORD len;
    PBYTE code;
} ShellCode;

static const ACCESS_MASK PROCESS_VM_OPERATION  = 0x8;
static const ACCESS_MASK PROCESS_CREATE_THREAD = 0x2;
static const ACCESS_MASK PROCESS_VM_WRITE      = 0x20;

static const ACCESS_MASK THREAD_ALL_ACCESS     = 0x001FFFFF;

bool RemoteThreadInject(DWORD pid, ShellCode* sc);
