#pragma once
#include "Common.h"

void SysInit();
bool GetSSN(uint8_t* funcaddr, uint16_t* ssn);
bool MatchSSN(uint8_t* funcaddr, uint16_t* ssn);
bool CalculateSSN(uint8_t* funcaddr, uint16_t* ssn);