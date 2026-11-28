#pragma once

#include "WinTypes.h"

bool    CmpStrsIgnCase(PCSTR str1, PCSTR str2);
bool    CmpStrAndUniIgnCase(PCSTR str, PCWSTR uni);
DWORD64 Hash(PCSTR str);
DWORD64 HashUni(PCWSTR str);
