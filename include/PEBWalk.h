#pragma once
#include "Common.h"

typedef struct {
	uint8_t* addr;
	uint32_t size;
} SectionInfo;

void PLIInit();
uint8_t* GetDLLBaseAddrByName(const char* dllname);
uint8_t* GetDLLBaseAddrByHash(uint64_t hash);
uint8_t* GetFuncAddrByName(uint8_t* dll, const char* funcname);
uint8_t* GetFuncAddrByHash(uint8_t* dll, uint64_t hash);
uint8_t* GetFuncAddrByOrdinal(uint8_t* dll, uint32_t ordinal);
bool GetSectionAddrByName(uint8_t* img, const char* name, SectionInfo* sec);