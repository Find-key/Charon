#pragma once

/*
 * 定义全局常量、公共头文件与全局宏
 */

#include "WinTypes.h"
#include "WinApi.h"

#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define NtCurrentProcess() ((HANDLE)(LONG_PTR)-1)
#define NtCurrentThread()  ((HANDLE)(LONG_PTR)-2)
