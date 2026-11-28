#pragma once
#include "Common.h"
#include "PEBWalk.h"

typedef struct {
	uint32_t len;
	uint64_t gadget;
} GadgetInfo;

static const uint32_t PAGE_EXECUTE_READ = 0x20;
static const uint32_t PAGE_READWRITE = 0x04;
static const uint32_t PAGE_EXECUTE_READWRITE = 0x40;

static const uint32_t MEM_COMMIT = 0x1000;
static const uint32_t MEM_RESERVE = 0x2000;

uint8_t* MemAlloc(uint64_t size);
bool MemFree(uint8_t** addr);
bool MemChg(uint8_t* addr, uint64_t size, uint32_t perm);
void MemCopy(void* taddr, const void* oaddr, uint64_t size);

uint8_t* FindGadget(SectionInfo* sec, GadgetInfo* gi);