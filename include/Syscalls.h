#pragma once

#include "WinTypes.h"

VOID SysInit(VOID);
bool GetSSN(PVOID funcaddr, PWORD ssn);
bool MatchSSN(PVOID funcaddr, PWORD ssn);
bool CalculateSSN(PVOID funcaddr, PWORD ssn);
