#include "Common.h"
#include "StackSpoof.h"
#include "Syscalls.h"
#include "Test.h"
#include <generated/BuildConfig.h>

/**
 * @brief 执行运行时全局初始化（动态 API 解析、系统调用地址定位与栈欺骗配置）
 *
 * @return bool  初始化全部成功返回 true，否则返回 false
 */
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

/**
 * @brief 程序入口：初始化核心模块并运行自测
 *
 * @return int  成功返回 0，失败返回非 0
 */
int main(void) {
    if (!Init()) {
        return -1;
    }

    return Test();
}
