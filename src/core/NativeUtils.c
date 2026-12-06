#include "NativeUtils.h"
#include "generated/BuildConfig.h"

/* ==================== 内部哈希步进与收尾 ==================== */

static DWORD64 HashStep(DWORD64 hash, DWORD64 ch) {
#if CHARON_HASH_ALGO == CHARON_HASH_ALGO_DJB2
    return ((hash << 5) + hash) + ch;
#elif CHARON_HASH_ALGO == CHARON_HASH_ALGO_FNV1A
    return (hash ^ ch) * 0x00000100000001B3ULL;
#elif CHARON_HASH_ALGO == CHARON_HASH_ALGO_SDBM
    return ch + (hash << 6) + (hash << 16) - hash;
#elif CHARON_HASH_ALGO == CHARON_HASH_ALGO_ROR13
    return ((hash >> 13) | (hash << 51)) + ch;
#elif CHARON_HASH_ALGO == CHARON_HASH_ALGO_SPLITMIX64
    hash = (hash ^ ch) * 0xBF58476D1CE4E5B9ULL;
    return (hash << 27) | (hash >> 37);
#else
#error "Unsupported CHARON_HASH_ALGO value"
#endif
}

static DWORD64 HashFinish(DWORD64 hash) {
#if CHARON_HASH_ALGO == CHARON_HASH_ALGO_SPLITMIX64
    hash ^= hash >> 30;
    hash *= 0xBF58476D1CE4E5B9ULL;
    hash ^= hash >> 27;
    hash *= 0x94D049BB133111EBULL;
    hash ^= hash >> 31;
#endif
    return hash;
}

/* ==================== 字符串比较实现 ==================== */

/**
 * @brief 忽略大小写比较两个 ANSI 字符串
 *
 * @param[in]  str1  第一个以 '\0' 结尾的 ANSI 字符串
 * @param[in]  str2  第二个以 '\0' 结尾的 ANSI 字符串
 *
 * @return bool  相等返回 true，否则返回 false
 */
bool CmpStrsIgnCase(PCSTR str1, PCSTR str2) {
    DWORD i = 0;
    for (;; i++) {
        CHAR a = str1[i];
        if ('a' <= a && a <= 'z') {
            a -= 32;
        }

        CHAR b = str2[i];
        if ('a' <= b && b <= 'z') {
            b -= 32;
        }

        if (a != b) {
            return false;
        }

        if (a == 0) {
            return true;
        }
    }
}

/**
 * @brief 忽略大小写比较 ANSI 字符串与 UTF-16LE 宽字符串
 *
 * @param[in]  str  以 '\0' 结尾的 ANSI 字符串
 * @param[in]  uni  以 L'\0' 结尾的宽字符串
 *
 * @return bool  相等返回 true，否则返回 false
 */
bool CmpStrAndUniIgnCase(PCSTR str, PCWSTR uni) {
    DWORD i = 0;
    for (;; i++) {
        CHAR a = str[i];
        if ('a' <= a && a <= 'z') {
            a -= 32;
        }

        WCHAR b = uni[i];
        if (L'a' <= b && b <= L'z') {
            b -= 32;
        }

        if ((WCHAR)(BYTE)a != b) {
            return false;
        }

        if (a == 0) {
            return true;
        }
    }
}

/* ==================== 哈希计算实现 ==================== */

/**
 * @brief 计算 ANSI 字符串的哈希值（区分大小写，算法由 charon.zon 配置）
 *
 * @param[in]  str  以 '\0' 结尾的 ANSI 字符串
 *
 * @return DWORD64  64 位哈希值（str 为 NULL 时返回 0）
 */
DWORD64 Hash(PCSTR str) {
    if (!str) {
        return 0;
    }

    DWORD64 hash = CHARON_HASH_SEED;
    for (DWORD i = 0; str[i] != '\0'; i++) {
        hash = HashStep(hash, (BYTE)str[i]);
    }

    return HashFinish(hash);
}

/**
 * @brief 计算 UTF-16LE 宽字符串的哈希值（忽略 ASCII 大小写，算法由 charon.zon 配置）
 *
 * @param[in]  str  以 L'\0' 结尾的宽字符串
 *
 * @return DWORD64  64 位哈希值（str 为 NULL 时返回 0）
 */
DWORD64 HashUni(PCWSTR str) {
    if (!str) {
        return 0;
    }

    DWORD64 hash = CHARON_HASH_SEED;
    for (DWORD i = 0; str[i] != L'\0'; i++) {
        WCHAR ch = str[i];
        if (L'A' <= ch && ch <= L'Z') {
            ch += 32;
        }
        hash = HashStep(hash, ch);
    }

    return HashFinish(hash);
}

/**
 * @brief 计算定长上限 ANSI 字符串的哈希值（忽略 ASCII 大小写，算法由 charon.zon 配置）
 *
 * @param[in]  str     ANSI 字符串起始地址（如 PE 8 字节节区名）
 * @param[in]  maxLen  最多读取的字节数（遇到 '\0' 提前结束）
 *
 * @return DWORD64  64 位哈希值（str 为 NULL 时返回 0）
 */
DWORD64 HashIgnCaseN(PCSTR str, SIZE_T maxLen) {
    if (!str) {
        return 0;
    }

    DWORD64 hash = CHARON_HASH_SEED;
    for (SIZE_T i = 0; i < maxLen && str[i] != '\0'; i++) {
        CHAR ch = str[i];
        if ('A' <= ch && ch <= 'Z') {
            ch += 32;
        }
        hash = HashStep(hash, (BYTE)ch);
    }

    return HashFinish(hash);
}
