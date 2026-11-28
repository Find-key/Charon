#include "Common.h"
#include "Syscalls.h"
#include "Test.h"

static bool Init(VOID) {
    if (!ApiInit()) {
        return false;
    }

    SysInit();
    return true;
}

int main(void) {
    if (!Init()) {
        return -1;
    }

    return Test();
}
