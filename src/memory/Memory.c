#include "Memory.h"
#include "Globals.h"

/**
 * @brief 申请可读可写内存
 *
 * @param[in]  size  申请内存的大小
 *
 * @return PVOID  成功返回地址，失败返回 NULL
 */
PVOID MemAlloc(SIZE_T size) {
    PVOID  Address = NULL;
    SIZE_T MemSize = size;

    if (NT_SUCCESS(API.NtAllocateVirtualMemory(NtCurrentProcess(), &Address, 0, &MemSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE))) {
        return Address;
    }

    return NULL;
}

/**
 * @brief 修改指定内存权限
 *
 * @param[in]  addr  内存地址
 * @param[in]  size  指定的大小
 * @param[in]  perm  权限
 *
 * @return bool  成功返回 true，失败返回 false
 */
bool MemChg(PVOID addr, SIZE_T size, DWORD perm) {
    ULONG  old = 0;
    PVOID  Address = addr;
    SIZE_T MemSize = size;

    if (NT_SUCCESS(API.NtProtectVirtualMemory(NtCurrentProcess(), &Address, &MemSize, perm, &old))) {
        return true;
    }

    return false;
}

/**
 * @brief 自实现 memcpy
 *
 * @param[in]  taddr  目标地址
 * @param[in]  oaddr  源地址
 * @param[in]  size   指定的大小
 */
VOID MemCopy(PVOID taddr, LPCVOID oaddr, SIZE_T size) {
    __movsb((PBYTE)taddr, (const BYTE*)oaddr, size);
}

/**
 * @brief 释放申请的内存
 *
 * @param[in,out]  addr  内存地址指针
 *
 * @return bool  成功返回 true，失败返回 false
 */
bool MemFree(PVOID* addr) {
    SIZE_T Size = 0;
    if (NT_SUCCESS(API.NtFreeVirtualMemory(NtCurrentProcess(), addr, &Size, MEM_RELEASE))) {
        return true;
    }

    return false;
}

/* ---------------- m == 1 ---------------- */
static PBYTE find_m1(PBYTE hay, SIZE_T n, BYTE c) {
    SIZE_T i = 0;
    __m128i needle = _mm_set1_epi8((CHAR)c);
    for (; i + 16 <= n; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i*)(hay + i));
        UINT bits = (UINT)_mm_movemask_epi8(_mm_cmpeq_epi8(v, needle));
        if (bits) {
            ULONG b = 0;
            _BitScanForward(&b, bits);
            return hay + i + b;
        }
    }
    for (; i < n; ++i) {
        if (hay[i] == c) {
            return hay + i;
        }
    }
    return NULL;
}

/* ---------------- m == 2 ---------------- */
static PBYTE find_m2(PBYTE hay, SIZE_T n, BYTE a, BYTE b) {
    SIZE_T i = 0;
    __m128i na = _mm_set1_epi8((CHAR)a);
    __m128i nb = _mm_set1_epi8((CHAR)b);
    /* i+17<=n：v1 从 hay[i+1] 读 16 字节，必须 i+16 <= n-1 */
    for (; i + 17 <= n; i += 16) {
        __m128i v0 = _mm_loadu_si128((const __m128i*)(hay + i));
        __m128i v1 = _mm_loadu_si128((const __m128i*)(hay + i + 1));
        UINT m0 = (UINT)_mm_movemask_epi8(_mm_cmpeq_epi8(v0, na));
        UINT m1 = (UINT)_mm_movemask_epi8(_mm_cmpeq_epi8(v1, nb));
        UINT bits = m0 & m1;
        if (bits) {
            ULONG b_ = 0;
            _BitScanForward(&b_, bits);
            return hay + i + b_;
        }
    }
    for (; i + 2 <= n; ++i) {
        if (hay[i] == a && hay[i + 1] == b) {
            return hay + i;
        }
    }
    return NULL;
}

/* ---------------- m ∈ [3,8]：全同模式（如 90 90 90... / CC CC CC...）---------------- */
/* 每 16 字节做 m-1 次移位 and，一次处理 16 个候选，比逐候选快得多 */
static PBYTE find_uniform(PBYTE hay, SIZE_T n, BYTE c, DWORD m) {
    SIZE_T i = 0;
    __m128i needle = _mm_set1_epi8((CHAR)c);
    for (; i + 16 <= n; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i*)(hay + i));
        UINT eq = (UINT)_mm_movemask_epi8(_mm_cmpeq_epi8(v, needle));
        UINT run = eq;
        for (DWORD s = 1; s < m; ++s) {
            run &= (eq >> s);
        }
        if (run) {
            ULONG b = 0;
            _BitScanForward(&b, run);
            return hay + i + b;
        }
    }
    for (; i + m <= n; ++i) {
        INT ok = 1;
        for (DWORD k = 0; k < m; ++k) {
            if (hay[i + k] != c) {
                ok = 0;
                break;
            }
        }
        if (ok) {
            return hay + i;
        }
    }
    return NULL;
}

/* ---------------- m ∈ [3,8]：稀有字节锚点 ---------------- */
static VOID pick_anchor(const BYTE* pat, DWORD m, DWORD* apos_out, BYTE* anchor_out) {
    DWORD freq[256] = { 0 };          /* 1 KB 栈，非标准库 */
    DWORD i, best;
    for (i = 0; i < m; ++i) {
        ++freq[pat[i]];
    }
    *anchor_out = pat[0];
    *apos_out = 0;
    best = freq[pat[0]];
    for (i = 1; i < m; ++i) {
        if (freq[pat[i]] < best) {
            best = freq[pat[i]];
            *anchor_out = pat[i];
            *apos_out = i;
        }
    }
}

static PBYTE find_anchor(PBYTE hay, SIZE_T n,
    const BYTE* pat, DWORD m,
    BYTE anchor, DWORD apos,
    DWORD64 pat64, DWORD64 mask64) {
    SIZE_T last = n - m;              /* 最后一个合法起点 */
    SIZE_T i = 0;
    __m128i needle = _mm_set1_epi8((CHAR)anchor);

    for (; i + 16 <= n; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i*)(hay + i));
        UINT bits = (UINT)_mm_movemask_epi8(_mm_cmpeq_epi8(v, needle));
        while (bits) {
            ULONG bit = 0;
            SIZE_T off, start;
            _BitScanForward(&bit, bits);
            bits &= bits - 1;           /* 清最低置位 */
            off = i + bit;
            if (off < apos) {
                continue;               /* 锚点位置映射到负起点，跳过 */
            }
            start = off - apos;
            if (start > last) {
                return NULL;            /* 后续锚点只会更靠后，直接退出 */
            }
            if (start + 8 <= n) {
                /* 一次未对齐读 8 字节 + 掩码比较，O(1) 验证 */
                DWORD64 got = (DWORD64)_mm_cvtsi128_si64(
                    _mm_loadl_epi64((const __m128i*)(hay + start)));
                if ((got & mask64) == pat64) {
                    return hay + start;
                }
            } else {
                /* 末尾剩余 < 8 字节，逐字节验证（start + m <= n 保证安全） */
                INT ok = 1;
                for (DWORD k = 0; k < m; ++k) {
                    if (hay[start + k] != pat[k]) {
                        ok = 0;
                        break;
                    }
                }
                if (ok) {
                    return hay + start;
                }
            }
        }
    }
    for (; i < n; ++i) {
        if (hay[i] == anchor) {
            SIZE_T start;
            INT ok = 1;
            if (i < apos) {
                continue;
            }
            start = i - apos;
            if (start > last) {
                return NULL;
            }
            for (DWORD k = 0; k < m; ++k) {
                if (hay[start + k] != pat[k]) {
                    ok = 0;
                    break;
                }
            }
            if (ok) {
                return hay + start;
            }
        }
    }
    return NULL;
}

/**
 * @brief 在指定内存范围寻找 gadget
 *
 * @param[in]  sec  目标节信息
 * @param[in]  gi   搜索目标的信息
 *
 * @return PVOID  成功返回地址，失败返回 NULL
 */
PVOID FindGadget(SectionInfo* sec, GadgetInfo* gi) {
    if (!sec || !sec->addr || !sec->size || !gi) {
        return NULL;
    }

    PBYTE   addr = sec->addr;
    SIZE_T  size = sec->size;
    DWORD   m = gi->len;
    if (m == 0 || m > 8 || m > size) {
        return NULL;
    }

    BYTE    pat_bytes[8];
    DWORD64 pat = gi->gadget;
    DWORD64 mask = (m == 8) ? ~0ULL : ((1ULL << (m * 8)) - 1);
    pat &= mask;                        /* 清掉 gadget 高位垃圾字节 */

    /* x86 小端拆分：pat_bytes[0] 就是 gadget 最低字节 */
    for (DWORD i = 0; i < m; ++i) {
        pat_bytes[i] = (BYTE)(pat >> (8 * i));
    }

    if (m == 1) {
        return find_m1(addr, size, pat_bytes[0]);
    }
    if (m == 2) {
        return find_m2(addr, size, pat_bytes[0], pat_bytes[1]);
    }

    /* 全同模式专用路径 */
    INT uniform = 1;
    for (DWORD i = 1; i < m; ++i) {
        if (pat_bytes[i] != pat_bytes[0]) {
            uniform = 0;
            break;
        }
    }
    if (uniform) {
        return find_uniform(addr, size, pat_bytes[0], m);
    }

    DWORD apos = 0;
    BYTE  anchor = 0;
    pick_anchor(pat_bytes, m, &apos, &anchor);
    return find_anchor(addr, size, pat_bytes, m, anchor, apos, pat, mask);
}
