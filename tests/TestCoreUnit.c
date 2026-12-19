#include "Globals.h"
#include "Memory.h"
#include "NativeUtils.h"
#include "PEBWalk.h"
#include "StackSpoof.h"
#include "Syscalls.h"

#include <stdio.h>
#include <string.h>

static DWORD g_Pass = 0;
static DWORD g_Fail = 0;

static VOID Check(bool cond, PCSTR name) {
    if (cond) {
        g_Pass++;
    } else {
        g_Fail++;
        fprintf(stderr, "[CORE-FAIL] %s\n", name);
    }
}

/* ==================== FindGadget 全路径与跨界测试 ==================== */

static VOID TestFindGadget(VOID) {
    BYTE         hay[64];
    SectionInfo  sec = { hay, sizeof(hay) };
    GadgetInfo   gi = { 0 };

    Check(FindGadget(NULL, &gi) == NULL, "FindGadget(NULL sec) returns NULL");
    Check(FindGadget(&sec, NULL) == NULL, "FindGadget(NULL gi) returns NULL");
    gi.len = 0;
    Check(FindGadget(&sec, &gi) == NULL, "FindGadget(len=0) returns NULL");
    gi.len = 9;
    Check(FindGadget(&sec, &gi) == NULL, "FindGadget(len=9) returns NULL");
    sec.size = 3;
    gi.len = 4;
    Check(FindGadget(&sec, &gi) == NULL, "FindGadget(len>size) returns NULL");
    sec.size = sizeof(hay);

    /* m == 1 */
    memset(hay, 0xAA, sizeof(hay));
    hay[0] = 0xCC;
    gi.len = 1;
    gi.gadget = 0xDEAD00CCULL; /* 高位垃圾应被掩码清除 */
    Check(FindGadget(&sec, &gi) == hay + 0, "FindGadget m=1 start");
    hay[0] = 0xAA;
    hay[15] = 0xCC;
    Check(FindGadget(&sec, &gi) == hay + 15, "FindGadget m=1 idx 15");
    hay[15] = 0xAA;
    hay[16] = 0xCC;
    Check(FindGadget(&sec, &gi) == hay + 16, "FindGadget m=1 idx 16");
    hay[16] = 0xAA;
    hay[63] = 0xCC;
    Check(FindGadget(&sec, &gi) == hay + 63, "FindGadget m=1 tail");
    hay[63] = 0xAA;
    Check(FindGadget(&sec, &gi) == NULL, "FindGadget m=1 miss");

    /* m == 2 (含跨 16 字节边界) */
    memset(hay, 0x11, sizeof(hay));
    hay[15] = 0xFF;
    hay[16] = 0x23;
    gi.len = 2;
    gi.gadget = 0x23FFULL;
    Check(FindGadget(&sec, &gi) == hay + 15, "FindGadget m=2 cross 16-byte boundary");
    hay[15] = 0x11;
    hay[16] = 0x11;
    hay[62] = 0xFF;
    hay[63] = 0x23;
    Check(FindGadget(&sec, &gi) == hay + 62, "FindGadget m=2 tail");
    hay[62] = 0x11;
    hay[63] = 0x11;
    Check(FindGadget(&sec, &gi) == NULL, "FindGadget m=2 miss");

    /* m in [3,8] uniform: 覆盖起点 0..47 以及全部常见缓冲长度（含跨 16 字节块与尾部边界） */
    DWORD lengths[] = { 3, 4, 5, 6, 7, 8 };
    SIZE_T sizes[] = { 8, 15, 16, 17, 32, 47, 64 };
    for (SIZE_T li = 0; li < sizeof(lengths) / sizeof(lengths[0]); li++) {
        DWORD m = lengths[li];
        DWORD64 pat = 0;
        for (DWORD b = 0; b < m; b++) {
            pat |= (DWORD64)0x90ULL << (8 * b);
        }
        gi.len = m;
        gi.gadget = pat;

        for (SIZE_T si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
            SIZE_T n = sizes[si];
            if (n < m) {
                continue;
            }
            sec.size = (DWORD)n;
            for (SIZE_T pos = 0; pos <= n - m; pos++) {
                memset(hay, 0x41, n);
                memset(hay + pos, 0x90, m);
                PVOID got = FindGadget(&sec, &gi);
                if (got != hay + pos) {
                    g_Fail++;
                    fprintf(stderr, "[CORE-FAIL] find_uniform m=%lu n=%llu pos=%llu\n",
                        (unsigned long)m, (unsigned long long)n, (unsigned long long)pos);
                } else {
                    g_Pass++;
                }
            }
            memset(hay, 0x41, n);
            if (m > 1) {
                memset(hay + (n - (m - 1)), 0x90, m - 1);
            }
            Check(FindGadget(&sec, &gi) == NULL, "find_uniform miss with partial run");
        }
    }

    /* m in [3,8] anchor: 重复字节、off < apos、尾部剩余 < 8 字节与高位垃圾清零 */
    sec.size = sizeof(hay);
    memset(hay, 0x22, sizeof(hay));
    /* 模式: 0F 05 C3 (3B)，含跨 16 字节边界与末尾 < 8B */
    gi.len = 3;
    gi.gadget = 0xAABBCCDDC3050FULL;
    hay[15] = 0x0F;
    hay[16] = 0x05;
    hay[17] = 0xC3;
    Check(FindGadget(&sec, &gi) == hay + 15, "find_anchor 3B cross 16-byte boundary");
    memset(hay, 0x22, sizeof(hay));
    hay[61] = 0x0F;
    hay[62] = 0x05;
    hay[63] = 0xC3;
    Check(FindGadget(&sec, &gi) == hay + 61, "find_anchor 3B tail (<8B left)");
    /* 模式含重复字节，测试 apos > 0 且开头出现锚点字节（off < apos） */
    memset(hay, 0x55, sizeof(hay));
    hay[0] = 0x77; /* off=0 < apos=2 */
    BYTE pat5[5] = { 0x11, 0x11, 0x77, 0x11, 0x22 };
    memcpy(hay + 59, pat5, 5);
    gi.len = 5;
    gi.gadget = 0x2211771111ULL;
    Check(FindGadget(&sec, &gi) == hay + 59, "find_anchor 5B off<apos & tail");
    memset(hay + 59, 0x55, 5);
    Check(FindGadget(&sec, &gi) == NULL, "find_anchor 5B miss");
}

/* ==================== NativeUtils 空指针、定长与大小写测试 ==================== */

static VOID TestNativeUtils(VOID) {
    Check(!CmpStrs(NULL, "a") && !CmpStrs("a", NULL), "CmpStrs NULL safe");
    Check(!CmpStrsIgnCase(NULL, "a") && !CmpStrsIgnCase("a", NULL), "CmpStrsIgnCase NULL safe");
    Check(!CmpStrToFixedIgnCase(NULL, "a", 1) && !CmpStrToFixedIgnCase("a", NULL, 1),
        "CmpStrToFixedIgnCase NULL safe");
    Check(!CmpStrAndUniIgnCase(NULL, L"a") && !CmpStrAndUniIgnCase("a", NULL),
        "CmpStrAndUniIgnCase NULL safe");
    Check(!CmpStrAndUniIgnCaseN(NULL, L"a", 1) && !CmpStrAndUniIgnCaseN("a", NULL, 1),
        "CmpStrAndUniIgnCaseN NULL safe");
    Check(Hash(NULL) == 0 && HashUni(NULL) == 0 && HashUniLen(NULL, 4) == 0 && HashIgnCaseN(NULL, 4) == 0,
        "Hash* NULL safe");

    Check(CmpStrs("NtReadFile", "NtReadFile"), "CmpStrs exact match");
    Check(!CmpStrs("NtReadFile", "ntreadfile"), "CmpStrs case-sensitive");
    Check(CmpStrsIgnCase("NtReadFile", "ntreadfile"), "CmpStrsIgnCase match");

    char fixed8WithSentinel[9] = { '.', '1', '2', '3', '4', '5', '6', '7', 'X' };
    Check(CmpStrToFixedIgnCase(".1234567", fixed8WithSentinel, 8),
        "CmpStrToFixedIgnCase handles non-NUL 8-byte name");
    Check(!CmpStrToFixedIgnCase(".1234567X", fixed8WithSentinel, 8),
        "CmpStrToFixedIgnCase rejects overlong query without OOB");
    char padded8[8] = { '.', 't', 'e', 'x', 't', 0, 0, 0 };
    Check(CmpStrToFixedIgnCase(".TEXT", padded8, 8), "CmpStrToFixedIgnCase matches NUL-padded name");

    WCHAR wideNoNul[10] = { L'N', L'T', L'D', L'L', L'L', L'.', L'D', L'L', L'L', L'X' };
    Check(CmpStrAndUniIgnCaseN("ntdll.dll", wideNoNul, 9),
        "CmpStrAndUniIgnCaseN respects explicit length");
    Check(!CmpStrAndUniIgnCaseN("ntdll.dllX", wideNoNul, 9),
        "CmpStrAndUniIgnCaseN rejects longer ANSI string");
    Check(HashUniLen(wideNoNul, 9) == HashUni(L"ntdll.dll"),
        "HashUniLen matches HashUni on bounded slice");
}

/* ==================== 合成 PE32+ 映像：PEBWalk 与 SortSSN 测试 ==================== */

#define FAKE_IMG_SIZE 0x2000U

static VOID BuildSyntheticPe(BYTE img[FAKE_IMG_SIZE]) {
    memset(img, 0, FAKE_IMG_SIZE);

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage = FAKE_IMG_SIZE;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x400;

    PIMAGE_SECTION_HEADER secs = (PIMAGE_SECTION_HEADER)(
        (PBYTE)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
    memcpy(secs[0].Name, ".text\0\0\0", 8);
    secs[0].Misc.VirtualSize = 0x200;
    secs[0].VirtualAddress = 0x400;
    /* 紧邻的 8 字节非 NUL 结尾节区名 */
    memcpy(secs[1].Name, ".1234567", 8);
    secs[1].Misc.VirtualSize = 0x100;
    secs[1].VirtualAddress = 0x600;

    /* 3 个未 Hook/Hook 混合的 Zw* 存根 + 1 个别名导出 + 1 个自循环转发 */
    /* ZwAlpha @ 0x400 (SSN=0) */
    static const BYTE stub0[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
    /* ZwBeta  @ 0x420 (被 E9 Hook, SSN=1) */
    static const BYTE stub1[] = { 0xE9, 0x11, 0x22, 0x33, 0x44 };
    /* ZwGamma @ 0x440 (SSN=2) */
    static const BYTE stub2[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x02, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
    memcpy(img + 0x400, stub0, sizeof(stub0));
    memcpy(img + 0x420, stub1, sizeof(stub1));
    memcpy(img + 0x440, stub2, sizeof(stub2));

    /* EAT @ 0x1000: 函数 5 项，导出名 6 项（故意乱序放入 ZwGamma, ZwAlpha, ZwBeta, ZwAlphaAlias, LoopFwd, MyFunc） */
    PIMAGE_EXPORT_DIRECTORY eat = (PIMAGE_EXPORT_DIRECTORY)(img + 0x1000);
    eat->Base = 10;
    eat->NumberOfFunctions = 5;
    eat->NumberOfNames = 6;
    eat->AddressOfFunctions = 0x1040;
    eat->AddressOfNames = 0x1060;
    eat->AddressOfNameOrdinals = 0x1080;

    PDWORD funcs = (PDWORD)(img + 0x1040);
    funcs[0] = 0x400;  /* ZwAlpha */
    funcs[1] = 0x420;  /* ZwBeta (hooked) */
    funcs[2] = 0x440;  /* ZwGamma */
    funcs[3] = 0x1200; /* forwarder string (within EAT) */
    funcs[4] = 0x460;  /* MyFunc */

    PDWORD names = (PDWORD)(img + 0x1060);
    names[0] = 0x1100; /* "ZwGamma" */
    names[1] = 0x1110; /* "ZwAlpha" */
    names[2] = 0x1120; /* "ZwBeta" */
    names[3] = 0x1130; /* "ZwAlphaAlias" -> funcs[0] duplicate RVA */
    names[4] = 0x1140; /* "LoopFwd" */
    names[5] = 0x1150; /* "MyFunc" */

    PWORD ords = (PWORD)(img + 0x1080);
    ords[0] = 2;
    ords[1] = 0;
    ords[2] = 1;
    ords[3] = 0;
    ords[4] = 3;
    ords[5] = 4;

    strcpy((char*)(img + 0x1100), "ZwGamma");
    strcpy((char*)(img + 0x1110), "ZwAlpha");
    strcpy((char*)(img + 0x1120), "ZwBeta");
    strcpy((char*)(img + 0x1130), "ZwAlphaAlias");
    strcpy((char*)(img + 0x1140), "LoopFwd");
    strcpy((char*)(img + 0x1150), "MyFunc");
    strcpy((char*)(img + 0x1200), "ntdll.LoopFwd");
}

static VOID TestSyntheticPeAndSortSSN(VOID) {
    BYTE img[FAKE_IMG_SIZE];
    BuildSyntheticPe(img);

    SectionInfo sec = { 0 };
    Check(GetSectionAddrByName(img, ".1234567", &sec) && sec.addr == img + 0x600 && sec.size == 0x100,
        "GetSectionAddrByName handles 8-byte non-NUL section name");
    Check(GetSectionAddrByHash(img, HashIgnCaseN(".1234567", 8), &sec) && sec.addr == img + 0x600,
        "GetSectionAddrByHash matches 8-byte section name");
    Check(!GetSectionAddrByName(img, ".12345678", &sec),
        "GetSectionAddrByName rejects 9-char query");

    Check(GetFuncAddrByName((HMODULE)img, "MyFunc") == img + 0x460,
        "GetFuncAddrByName exact match");
    Check(GetFuncAddrByName((HMODULE)img, "myfunc") == NULL,
        "GetFuncAddrByName is case-sensitive");
    Check(GetFuncAddrByHash((HMODULE)img, Hash("MyFunc")) == img + 0x460,
        "GetFuncAddrByHash exact match");
    Check(GetFuncAddrByHash((HMODULE)img, Hash("myfunc")) == NULL,
        "GetFuncAddrByHash is case-sensitive");
    Check(GetFuncAddrByOrdinal((HMODULE)img, 14) == img + 0x460,
        "GetFuncAddrByOrdinal respects OrdinalBase");
    Check(GetFuncAddrByOrdinal((HMODULE)img, 9) == NULL,
        "GetFuncAddrByOrdinal rejects below OrdinalBase");

    /* 损坏的 PE32 Magic / 截断 SizeOfImage 必须被拒绝 */
    BYTE bad[FAKE_IMG_SIZE];
    memcpy(bad, img, FAKE_IMG_SIZE);
    ((PIMAGE_NT_HEADERS64)(bad + 0x80))->OptionalHeader.Magic = 0x010B;
    EAT_INFO eat = { 0 };
    Check(!GetEatInfo((HMODULE)bad, &eat), "GetEatInfo rejects PE32 magic");

    memcpy(bad, img, FAKE_IMG_SIZE);
    ((PIMAGE_NT_HEADERS64)(bad + 0x80))->OptionalHeader.SizeOfImage = 0x1020;
    Check(!GetEatInfo((HMODULE)bad, &eat), "GetEatInfo rejects truncated SizeOfImage");

    memcpy(bad, img, FAKE_IMG_SIZE);
    ((PIMAGE_EXPORT_DIRECTORY)(bad + 0x1000))->AddressOfNameOrdinals = 0x1FF8;
    Check(!GetEatInfo((HMODULE)bad, &eat), "GetEatInfo rejects out-of-image ordinals array");

    /* 无任何系统调用初始化状态下验证 SortSSN / MatchSSN / CalculateSSN */
    HMODULE savedNtdll = pNtdll;
    pNtdll = (HMODULE)img;

    WORD ssn = 0xFFFF;
    Check(MatchSSN(img + 0x400, &ssn) && ssn == 0, "MatchSSN stub0 == 0");
    Check(!MatchSSN(img + 0x420, &ssn), "MatchSSN rejects hooked stub1");
    Check(CalculateSSN(img + 0x420, &ssn) && ssn == 1, "CalculateSSN infers hooked stub1 == 1");
    Check(SortSSN(img + 0x400, &ssn) && ssn == 0, "SortSSN stub0 == 0 (no MemAlloc)");
    Check(SortSSN(img + 0x420, &ssn) && ssn == 1, "SortSSN infers hooked stub1 == 1 with dedup");
    Check(SortSSN(img + 0x440, &ssn) && ssn == 2, "SortSSN stub2 == 2 with dedup");

    /* 自循环转发深度超限保护 */
    Check(GetFuncAddrByName((HMODULE)img, "LoopFwd") == NULL,
        "ResolveForwarder terminates on self-referential loop");

    pNtdll = savedNtdll;
}

/* ==================== CalcUnwindFrameSizeBounded 合成测试 ==================== */

static VOID TestUnwindParser(VOID) {
    BYTE  buf[0x200];
    DWORD frameSize = 0;
    BYTE  prolog = 0;

    /* 1. 标准 PUSH_NONVOL (8B) + ALLOC_SMALL OpInfo=3 (32B) = 0x28 */
    memset(buf, 0, sizeof(buf));
    RUNTIME_FUNCTION rf1 = { 0x10, 0x40, 0x80 };
    PUNWIND_INFO     u1 = (PUNWIND_INFO)(buf + 0x80);
    u1->Version = 1;
    u1->SizeOfProlog = 7;
    u1->CountOfCodes = 2;
    u1->UnwindCode[0].UnwindOp = UWOP_PUSH_NONVOL;
    u1->UnwindCode[1].UnwindOp = UWOP_ALLOC_SMALL;
    u1->UnwindCode[1].OpInfo = 3;
    Check(CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf1, &frameSize, &prolog) &&
              frameSize == 0x28 && prolog == 7,
        "Unwind standard PUSH + ALLOC_SMALL == 0x28");

    /* 2. ALLOC_LARGE OpInfo=0 (0x20 * 8 = 0x100) + PUSH_NONVOL (8) = 0x108 */
    memset(buf, 0, sizeof(buf));
    RUNTIME_FUNCTION rf2 = { 0x10, 0x40, 0x80 };
    PUNWIND_INFO     u2 = (PUNWIND_INFO)(buf + 0x80);
    u2->Version = 1;
    u2->CountOfCodes = 3;
    u2->UnwindCode[0].UnwindOp = UWOP_ALLOC_LARGE;
    u2->UnwindCode[0].OpInfo = 0;
    u2->UnwindCode[1].FrameOffset = 0x20;
    u2->UnwindCode[2].UnwindOp = UWOP_PUSH_NONVOL;
    Check(CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf2, &frameSize, NULL) && frameSize == 0x108,
        "Unwind ALLOC_LARGE (OpInfo=0) == 0x108");

    /* 3. UNW_FLAG_CHAININFO 累加父帧 0x20 + 子帧 0x18 = 0x38 */
    memset(buf, 0, sizeof(buf));
    RUNTIME_FUNCTION rf3 = { 0x10, 0x40, 0x80 };
    PUNWIND_INFO     u3 = (PUNWIND_INFO)(buf + 0x80);
    u3->Version = 1;
    u3->Flags = UNW_FLAG_CHAININFO;
    u3->CountOfCodes = 1;
    u3->UnwindCode[0].UnwindOp = UWOP_ALLOC_SMALL;
    u3->UnwindCode[0].OpInfo = 2; /* 24 = 0x18 */
    PRUNTIME_FUNCTION chained = (PRUNTIME_FUNCTION)&u3->UnwindCode[2];
    chained->BeginAddress = 0x10;
    chained->EndAddress = 0x50;
    chained->UnwindData = 0xC0;
    PUNWIND_INFO u3p = (PUNWIND_INFO)(buf + 0xC0);
    u3p->Version = 1;
    u3p->CountOfCodes = 1;
    u3p->UnwindCode[0].UnwindOp = UWOP_ALLOC_SMALL;
    u3p->UnwindCode[0].OpInfo = 3; /* 32 = 0x20 */
    Check(CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf3, &frameSize, NULL) && frameSize == 0x38,
        "Unwind CHAININFO sums child + parent == 0x38");

    /* 4. 间接 RUNTIME_FUNCTION (UnwindData & 1) */
    memset(buf, 0, sizeof(buf));
    RUNTIME_FUNCTION rf4 = { 0x10, 0x40, 0x80 | 1 };
    PRUNTIME_FUNCTION targetRf = (PRUNTIME_FUNCTION)(buf + 0x80);
    targetRf->BeginAddress = 0x10;
    targetRf->EndAddress = 0x40;
    targetRf->UnwindData = 0xA0;
    PUNWIND_INFO u4 = (PUNWIND_INFO)(buf + 0xA0);
    u4->Version = 1;
    u4->CountOfCodes = 1;
    u4->UnwindCode[0].UnwindOp = UWOP_ALLOC_SMALL;
    u4->UnwindCode[0].OpInfo = 4; /* 40 = 0x28 */
    Check(CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf4, &frameSize, NULL) && frameSize == 0x28,
        "Unwind follows indirect RUNTIME_FUNCTION (UnwindData & 1)");

    /* 5. 自引用间接记录防死循环 */
    targetRf->UnwindData = 0x80 | 1;
    Check(!CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf4, &frameSize, NULL),
        "Unwind rejects indirect RUNTIME_FUNCTION cycle");

    /* 6. 拒绝 UWOP_SPARE_CODE / UWOP_EPILOG / FrameRegister != 0 / 非对齐帧 / 错误版本 / 越界 */
    memset(buf, 0, sizeof(buf));
    RUNTIME_FUNCTION rf6 = { 0x10, 0x40, 0x80 };
    PUNWIND_INFO     u6 = (PUNWIND_INFO)(buf + 0x80);
    u6->Version = 1;
    u6->CountOfCodes = 3;
    u6->UnwindCode[0].UnwindOp = UWOP_SPARE_CODE;
    Check(!CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf6, &frameSize, NULL),
        "Unwind rejects UWOP_SPARE_CODE");

    u6->UnwindCode[0].UnwindOp = UWOP_EPILOG;
    Check(!CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf6, &frameSize, NULL),
        "Unwind rejects UWOP_EPILOG");

    u6->CountOfCodes = 1;
    u6->UnwindCode[0].UnwindOp = UWOP_ALLOC_SMALL;
    u6->UnwindCode[0].OpInfo = 3; /* 0x20 misaligned */
    Check(!CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf6, &frameSize, NULL),
        "Unwind rejects misaligned frame (0x20)");

    u6->UnwindCode[0].OpInfo = 4;
    u6->FrameRegister = 5;
    Check(!CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf6, &frameSize, NULL),
        "Unwind rejects non-zero FrameRegister");

    u6->FrameRegister = 0;
    u6->Version = 3;
    Check(!CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf6, &frameSize, NULL),
        "Unwind rejects invalid UNWIND_INFO version");

    u6->Version = 1;
    rf6.UnwindData = sizeof(buf) - 2;
    Check(!CalcUnwindFrameSizeBounded(buf, sizeof(buf), &rf6, &frameSize, NULL),
        "Unwind rejects out-of-image UnwindData");
}

int main(void) {
    TestFindGadget();
    TestNativeUtils();
    TestSyntheticPeAndSortSSN();
    TestUnwindParser();

    if (g_Fail > 0) {
        fprintf(stderr, "TestCoreUnit: FAILED (Passed=%lu, Failed=%lu)\n",
            (unsigned long)g_Pass, (unsigned long)g_Fail);
        return 1;
    }

    printf("TestCoreUnit: PASSED (Passed=%lu, Failed=0)\n", (unsigned long)g_Pass);
    return 0;
}
