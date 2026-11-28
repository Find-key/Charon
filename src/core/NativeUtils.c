#include "NativeUtils.h"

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

DWORD64 Hash(PCSTR str) {
    DWORD64 hash = 5381;

    for (DWORD i = 0; str[i] != '\0'; i++) {
        hash = ((hash << 5) + hash) + (BYTE)str[i];
    }

    return hash;
}

DWORD64 HashUni(PCWSTR str) {
    DWORD64 hash = 5381;

    for (DWORD i = 0; str[i] != L'\0'; i++) {
        hash = ((hash << 5) + hash) + str[i];
    }

    return hash;
}
