#pragma once
#include "Common.h"
#include "PEBWalk.h"

typedef struct {
	uint32_t len;
	uint64_t gadget;
} GadgetInfo;

uint8_t* MemAlloc(uint64_t size);
bool MemFree(uint8_t** addr);
bool MemChg(uint8_t* addr, uint64_t size, uint32_t perm);
void MemCopy(uint8_t* taddr, uint8_t* oaddr, uint64_t size);

uint8_t* FindGadget(SectionInfo* sec, GadgetInfo* gi);