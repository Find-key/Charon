#include "NativeUtils.h"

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

/**
 * @brief 计算 ANSI 字符串的 DJB2 哈希值（区分大小写）
 *
 * @param[in]  str  以 '\0' 结尾的 ANSI 字符串
 *
 * @return DWORD64  64 位 DJB2 哈希值
 */
DWORD64 Hash(PCSTR str) {
    DWORD64 hash = 5381;

    for (DWORD i = 0; str[i] != '\0'; i++) {
        hash = ((hash << 5) + hash) + (BYTE)str[i];
    }

    return hash;
}

/**
 * @brief 计算 UTF-16LE 宽字符串的 DJB2 哈希值（区分大小写）
 *
 * @param[in]  str  以 L'\0' 结尾的宽字符串
 *
 * @return DWORD64  64 位 DJB2 哈希值
 */
DWORD64 HashUni(PCWSTR str) {
    DWORD64 hash = 5381;

    for (DWORD i = 0; str[i] != L'\0'; i++) {
        hash = ((hash << 5) + hash) + str[i];
    }

    return hash;
}
