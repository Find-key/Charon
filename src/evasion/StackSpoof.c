#include "StackSpoof.h"
#include "Globals.h"
#include "Memory.h"

static GadgetInfo g_JmpRbxGadget = { 2, 0x23ff }; /* jmp qword ptr [rbx] */
PVOID gad = NULL; /* 由 StackSpoof.S 通过 .extern 引用 */

/**
 * @brief 初始化用于调用栈混淆的 ntdll gadget 地址
 *
 * @return PVOID  成功返回 gadget 地址，失败返回 NULL
 */
PVOID InitSpoofGadget(VOID) {
    if (gad == NULL) {
        SectionInfo NtText = { 0 };
        if (GetSectionAddrByName(pNtdll, ".text", &NtText)) {
            gad = FindGadget(&NtText, &g_JmpRbxGadget);
        }
    }

    return gad;
}
