#include "StackSpoof.h"
#include "Memory.h"
#include "Globals.h"

GadgetInfo gi = { 2, 0x23ff };		// jmp qword ptr [rbx]
void* gad = 0;

/**
 * @brief 初始化用于调用栈混淆的 ntdll gadget 地址
 *
 * @return void*  成功返回 gadget 地址，失败返回 0
 */
void* InitSpoofGadget(void) {
	if (gad == 0) {
		SectionInfo NtText = { 0 };
		if (GetSectionAddrByName(pNtdll, ".text", &NtText)) {
			gad = FindGadget(&NtText, &gi);
		}
	}

	return gad;
}
