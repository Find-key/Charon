#include "Common.h"
#include "StackSpoof.h"
#include "Syscalls.h"
#include <generated/BuildConfig.h>

static bool Init(VOID) {
    if (!ApiInit()) {
        return false;
    }

#if CHARON_USE_INDIRECT_SYSCALL
    if (!SysInit()) {
        return false;
    }
#endif

    if (!InitSpoofConfig()) {
        return false;
    }

    return true;
}

int main(void) {
    if (!Init()) {
        return -1;
    }

    return 0;
}
