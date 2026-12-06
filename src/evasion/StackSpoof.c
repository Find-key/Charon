#include "StackSpoof.h"
#include "Globals.h"
#include "Memory.h"
#include "generated/BuildConfig.h"
#if CHARON_USE_HASH_SECTION
#include "generated/ApiHashes.h"
#endif

static GadgetInfo g_JmpRbxGadget = { 2, 0x23ff }; /* jmp qword ptr [rbx] */
PVOID gad = NULL; /* 由 StackSpoof.S 通过 .extern 引用 */

/**
 * @brief 在 ntdll .text 节中搜索并缓存 jmp qword ptr [rbx] gadget 地址
 *
 * @return PVOID  成功返回 gadget 地址，失败返回 NULL
 */
PVOID InitSpoofGadget(VOID) {
    if (gad == NULL) {
        SectionInfo NtText = { 0 };
#if CHARON_USE_HASH_SECTION
        if (GetSectionAddrByHash(pNtdll, CHARON_HASH_SEC_TEXT, &NtText)) {
#else
        if (GetSectionAddrByName(pNtdll, ".text", &NtText)) {
#endif
            gad = FindGadget(&NtText, &g_JmpRbxGadget);
        }
    }

    return gad;
}
