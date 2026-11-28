#pragma once

#include "WinTypes.h"

typedef struct _ShellCode {
    DWORD len;
    PBYTE code;
} ShellCode;

bool RemoteThreadInject(DWORD pid, ShellCode* sc);
