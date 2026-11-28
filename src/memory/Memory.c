#include "Memory.h"
#include "Globals.h"

/**
 * @brief 申请可读可写内存
 *
 * @param[in]  size  申请内存的大小
 *
 * @return uint8_t*  成功返回地址，失败返回 0
 */
uint8_t* MemAlloc(uint64_t size) {
    uint8_t* Address = 0;
    uint64_t MemSize = size;

    if (API.NtAllocateVirtualMemory((uint8_t*)(uint64_t)-1, &Address, 0, &MemSize, 0x3000, 0x04) == 0) {
        return Address;
    }

    return 0;
}


/**
 * @brief 修改指定内存权限
 *
 * @param[in]  addr  内存地址
 * @param[in]  size  指定的大小
 * @param[in]  perm  权限
 *
 * @return bool  成功返回 true ，失败返回 false
 */
bool MemChg(uint8_t* addr, uint64_t size, uint32_t perm) {
    uint32_t old = 0;
    uint8_t* Address = addr;
    uint64_t MemSize = size;

    if (API.NtProtectVirtualMemory((uint8_t*)(uint64_t)-1, &Address, &MemSize, perm, &old) == 0) {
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
void MemCopy(void* taddr, const void* oaddr, uint64_t size) {
    __movsb((unsigned char*)taddr, (const unsigned char*)oaddr, size);
}


/**
 * @brief 释放申请的内存
 *
 * @param[in]  addr  内存地址
 *
 */
bool MemFree(uint8_t** addr) {
    uint64_t Size = 0;
    if (API.NtFreeVirtualMemory((void*)(uint64_t)-1, (void**)addr, &Size, 0x8000) >= 0 ) {
        return true;
    }

    return false;
}

/* ---------------- m == 1 ---------------- */
static uint8_t* find_m1(uint8_t* hay, uint64_t n, uint8_t c) {
    uint64_t i = 0;
    __m128i needle = _mm_set1_epi8((char)c);
    for (; i + 16 <= n; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i*)(hay + i));
        unsigned int bits = (unsigned int)_mm_movemask_epi8(_mm_cmpeq_epi8(v, needle));
        if (bits) { unsigned long b; _BitScanForward(&b, bits); return hay + i + b; }
    }
    for (; i < n; ++i) if (hay[i] == c) return hay + i;
    return 0;
}

/* ---------------- m == 2 ---------------- */
static uint8_t* find_m2(uint8_t* hay, uint64_t n, uint8_t a, uint8_t b) {
    uint64_t i = 0;
    __m128i na = _mm_set1_epi8((char)a);
    __m128i nb = _mm_set1_epi8((char)b);
    /* i+17<=n：v1 从 hay[i+1] 读 16 字节，必须 i+16 <= n-1 */
    for (; i + 17 <= n; i += 16) {
        __m128i v0 = _mm_loadu_si128((const __m128i*)(hay + i));
        __m128i v1 = _mm_loadu_si128((const __m128i*)(hay + i + 1));
        unsigned int m0 = (unsigned int)_mm_movemask_epi8(_mm_cmpeq_epi8(v0, na));
        unsigned int m1 = (unsigned int)_mm_movemask_epi8(_mm_cmpeq_epi8(v1, nb));
        unsigned int bits = m0 & m1;
        if (bits) { unsigned long b_; _BitScanForward(&b_, bits); return hay + i + b_; }
    }
    for (; i + 2 <= n; ++i) if (hay[i] == a && hay[i + 1] == b) return hay + i;
    return 0;
}

/* ---------------- m ∈ [3,8]：全同模式（如 90 90 90... / CC CC CC...）---------------- */
/* 每 16 字节做 m-1 次移位 and，一次处理 16 个候选，比逐候选快得多 */
static uint8_t* find_uniform(uint8_t* hay, uint64_t n, uint8_t c, uint32_t m) {
    uint64_t i = 0;
    __m128i needle = _mm_set1_epi8((char)c);
    for (; i + 16 <= n; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i*)(hay + i));
        unsigned int eq = (unsigned int)_mm_movemask_epi8(_mm_cmpeq_epi8(v, needle));
        unsigned int run = eq;
        uint32_t s;
        for (s = 1; s < m; ++s) run &= (eq >> s);
        if (run) { unsigned long b; _BitScanForward(&b, run); return hay + i + b; }
    }
    for (; i + m <= n; ++i) {
        uint32_t k; int ok = 1;
        for (k = 0; k < m; ++k) if (hay[i + k] != c) { ok = 0; break; }
        if (ok) return hay + i;
    }
    return 0;
}

/* ---------------- m ∈ [3,8]：稀有字节锚点 ---------------- */
static void pick_anchor(const uint8_t* pat, uint32_t m,
    uint32_t* apos_out, uint8_t* anchor_out) {
    uint32_t freq[256] = { 0 };          /* 1 KB 栈，非标准库 */
    uint32_t i, best;
    for (i = 0; i < m; ++i) ++freq[pat[i]];
    *anchor_out = pat[0]; *apos_out = 0; best = freq[pat[0]];
    for (i = 1; i < m; ++i) {
        if (freq[pat[i]] < best) {
            best = freq[pat[i]];
            *anchor_out = pat[i];
            *apos_out = i;
        }
    }
}

static uint8_t* find_anchor(uint8_t* hay, uint64_t n,
    const uint8_t* pat, uint32_t m,
    uint8_t anchor, uint32_t apos,
    uint64_t pat64, uint64_t mask64) {
    uint64_t last = n - m;              /* 最后一个合法起点 */
    uint64_t i = 0;
    __m128i needle = _mm_set1_epi8((char)anchor);

    for (; i + 16 <= n; i += 16) {
        __m128i v = _mm_loadu_si128((const __m128i*)(hay + i));
        unsigned int bits = (unsigned int)_mm_movemask_epi8(_mm_cmpeq_epi8(v, needle));
        while (bits) {
            unsigned long bit;
            uint64_t off, start;
            _BitScanForward(&bit, bits);
            bits &= bits - 1;           /* 清最低置位 */
            off = i + bit;
            if (off < apos) continue;   /* 锚点位置映射到负起点，跳过 */
            start = off - apos;
            if (start > last) return 0; /* 后续锚点只会更靠后，直接退出 */
            if (start + 8 <= n) {
                /* 一次未对齐读 8 字节 + 掩码比较，O(1) 验证 */
                uint64_t got = (uint64_t)_mm_cvtsi128_si64(
                    _mm_loadl_epi64((const __m128i*)(hay + start)));
                if ((got & mask64) == pat64) return hay + start;
            }
            else {
                /* 末尾剩余 < 8 字节，逐字节验证（start + m <= n 保证安全） */
                uint32_t k; int ok = 1;
                for (k = 0; k < m; ++k)
                    if (hay[start + k] != pat[k]) { ok = 0; break; }
                if (ok) return hay + start;
            }
        }
    }
    for (; i < n; ++i) {
        if (hay[i] == anchor) {
            uint64_t start; uint32_t k; int ok = 1;
            if (i < apos) continue;
            start = i - apos;
            if (start > last) return 0;
            for (k = 0; k < m; ++k)
                if (hay[start + k] != pat[k]) { ok = 0; break; }
            if (ok) return hay + start;
        }
    }
    return 0;
}


/**
 * @brief 在指定内存范围寻找 gadget
 *
 * @param[in]  addr  搜索起始地址
 * @param[in]  size  搜索的范围大小
 * @param[in]  gi    搜索目标的信息
 *
 * @return uint8_t*  成功返回地址，失败返回 0
 */
uint8_t* FindGadget(SectionInfo* sec, GadgetInfo* gi) {
    uint8_t* addr = sec->addr;
    uint64_t size = sec->size;

    uint8_t  pat_bytes[8];
    uint64_t pat, mask, n;
    uint32_t m, i, apos;
    uint8_t  anchor;
    int      uniform;

    if (!addr || !size || !gi) return 0;
    m = gi->len;
    if (m == 0 || m > 8 || m > size) return 0;

    n = size;
    pat = gi->gadget;
    mask = (m == 8) ? ~0ULL : ((1ULL << (m * 8)) - 1);
    pat &= mask;                        /* 清掉 gadget 高位垃圾字节 */

    /* x86 小端拆分：pat_bytes[0] 就是 gadget 最低字节 */
    for (i = 0; i < m; ++i) pat_bytes[i] = (uint8_t)(pat >> (8 * i));

    if (m == 1) return find_m1(addr, n, pat_bytes[0]);
    if (m == 2) return find_m2(addr, n, pat_bytes[0], pat_bytes[1]);

    /* 全同模式专用路径 */
    uniform = 1;
    for (i = 1; i < m; ++i)
        if (pat_bytes[i] != pat_bytes[0]) { uniform = 0; break; }
    if (uniform) return find_uniform(addr, n, pat_bytes[0], m);

    pick_anchor(pat_bytes, m, &apos, &anchor);
    return find_anchor(addr, n, pat_bytes, m, anchor, apos, pat, mask);
}