#include "NativeUtils.h"
#include <generated/BuildConfig.h>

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

static CHAR AsciiToUpperA(CHAR ch) {
    return ('a' <= ch && ch <= 'z') ? (CHAR)(ch - 32) : ch;
}

static WCHAR AsciiToUpperW(WCHAR ch) {
    return (L'a' <= ch && ch <= L'z') ? (WCHAR)(ch - 32) : ch;
}

bool CmpStrs(PCSTR str1, PCSTR str2) {
    if (!str1 || !str2) {
        return false;
    }

    for (SIZE_T i = 0;; i++) {
        if (str1[i] != str2[i]) {
            return false;
        }
        if (str1[i] == '\0') {
            return true;
        }
    }
}

bool CmpStrsIgnCase(PCSTR str1, PCSTR str2) {
    if (!str1 || !str2) {
        return false;
    }

    for (SIZE_T i = 0;; i++) {
        CHAR a = AsciiToUpperA(str1[i]);
        CHAR b = AsciiToUpperA(str2[i]);

        if (a != b) {
            return false;
        }
        if (a == '\0') {
            return true;
        }
    }
}

bool CmpStrToFixedIgnCase(PCSTR str, PCSTR fixedBuf, SIZE_T fixedLen) {
    if (!str || !fixedBuf) {
        return false;
    }

    for (SIZE_T i = 0; i < fixedLen; i++) {
        CHAR a = AsciiToUpperA(str[i]);
        CHAR b = AsciiToUpperA(fixedBuf[i]);

        if (a != b) {
            return false;
        }
        if (a == '\0') {
            return true;
        }
    }

    return str[fixedLen] == '\0';
}

bool CmpStrAndUniIgnCase(PCSTR str, PCWSTR uni) {
    if (!str || !uni) {
        return false;
    }

    for (SIZE_T i = 0;; i++) {
        CHAR  a = AsciiToUpperA(str[i]);
        WCHAR b = AsciiToUpperW(uni[i]);

        if ((WCHAR)(BYTE)a != b) {
            return false;
        }
        if (a == '\0') {
            return true;
        }
    }
}

bool CmpStrAndUniIgnCaseN(PCSTR str, PCWSTR uni, SIZE_T uniCharLen) {
    if (!str || !uni) {
        return false;
    }

    for (SIZE_T i = 0; i < uniCharLen; i++) {
        CHAR  a = AsciiToUpperA(str[i]);
        WCHAR b = AsciiToUpperW(uni[i]);

        if ((WCHAR)(BYTE)a != b) {
            return false;
        }
        if (a == '\0') {
            return true;
        }
    }

    return str[uniCharLen] == '\0';
}

/* ==================== 哈希计算实现 ==================== */

DWORD64 Hash(PCSTR str) {
    if (!str) {
        return 0;
    }

    DWORD64 hash = CHARON_HASH_SEED;
    for (SIZE_T i = 0; str[i] != '\0'; i++) {
        hash = HashStep(hash, (BYTE)str[i]);
    }

    return HashFinish(hash);
}

DWORD64 HashUni(PCWSTR str) {
    if (!str) {
        return 0;
    }

    DWORD64 hash = CHARON_HASH_SEED;
    for (SIZE_T i = 0; str[i] != L'\0'; i++) {
        WCHAR ch = str[i];
        if (L'A' <= ch && ch <= L'Z') {
            ch += 32;
        }
        hash = HashStep(hash, ch);
    }

    return HashFinish(hash);
}

DWORD64 HashUniLen(PCWSTR str, SIZE_T charLen) {
    if (!str) {
        return 0;
    }

    DWORD64 hash = CHARON_HASH_SEED;
    for (SIZE_T i = 0; i < charLen && str[i] != L'\0'; i++) {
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
