#pragma once

// imgui 侧使用的 Capstone 反汇编封装。解码在应用进程内完成
// （绝不经过 agent socket），因此繁忙的 Lua 脚本 / hook
// 不会拖慢反汇编器，反之亦然。

#include <mutex>
#include <capstone/capstone.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace udt_disasm {

enum class Arch {
    Arm64 = 0,
    Arm = 1,
};

struct Insn {
    uint64_t    addr = 0;
    uint8_t     bytes[8] = {0};
    size_t      size = 0;
    bool        lenient = false;   // true = 宽松补解出来的（架构上不合法）
    std::string mnemonic;
    std::string op_str;
};

inline std::string BytesToHex(const uint8_t* data, size_t n) {
    static const char* kHex = "0123456789ABCDEF";
    std::string s;
    s.reserve(n * 3);
    for (size_t i = 0; i < n; ++i) {
        if (i) s.push_back(' ');
        s.push_back(kHex[data[i] >> 4]);
        s.push_back(kHex[data[i] & 0xF]);
    }
    return s;
}

// 从 base 开始解码 code[0..size) 中最多 maxInsns 条指令。
// 至少成功解码一条指令时返回 true。
inline bool Disassemble(Arch arch, const uint8_t* code, size_t size,
                        uint64_t base, size_t maxInsns,
                        std::vector<Insn>& out) {
    out.clear();
    if (!code || size == 0 || maxInsns == 0) return false;

    // 16 块反汇编 = 16 次初始化，这是"汇编半天不出来"的主因）。
    static std::mutex g_mtx;
    static csh g_a64 = 0;
    static csh g_arm = 0;
    std::lock_guard<std::mutex> lk(g_mtx);
    csh handle = 0;
    if (arch == Arch::Arm) {
        if (g_arm == 0 &&
            cs_open(CS_ARCH_ARM, CS_MODE_ARM, &g_arm) != CS_ERR_OK) return false;
        handle = g_arm;
    } else {
        if (g_a64 == 0 &&
            cs_open(CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, &g_a64) != CS_ERR_OK)
            return false;
        handle = g_a64;
    }

    cs_insn* insn = cs_malloc(handle);
    if (!insn) return false;

    const uint8_t* p = code;
    size_t remaining = size;
    uint64_t addr = base;
    bool ok = false;
    while (out.size() < maxInsns &&
           cs_disasm_iter(handle, &p, &remaining, &addr, insn)) {
        Insn it;
        it.addr = insn->address;
        it.size = insn->size;
        if (it.size > sizeof(it.bytes)) it.size = sizeof(it.bytes);
        if (it.size) memcpy(it.bytes, insn->bytes, it.size);
        it.mnemonic = insn->mnemonic;
        it.op_str = insn->op_str;
        out.push_back(std::move(it));
        ok = true;
    }

    cs_free(insn, 1);
    return ok;
}



// 宽松补解：capstone 严格按架构规范拒绝 imm6>=32 的 32 位移位类编码
// （真 CPU 执行会 UNDEFINED 陷阱），但 GG 的调试器不做这个校验、照字面解出来。
// 为了内存页和 GG 对齐，这里只补「字段全合法、只有移位量越界」的两类：
//   logical (shifted register) : bits28..24 = 01010
//   add/sub (shifted register) : bits28..24 = 01011
inline bool LenientDecodeWord(uint32_t w, std::string& mnem, std::string& ops) {
    const uint32_t cls = (w >> 24) & 0x1F;
    if (cls != 0x0A && cls != 0x0B) return false;

    const int sf    = (w >> 31) & 1;
    const int rd    = (int)(w & 0x1F);
    const int rn    = (int)((w >> 5) & 0x1F);
    const int rm    = (int)((w >> 16) & 0x1F);
    const int imm6  = (int)((w >> 10) & 0x3F);
    const int shf   = (int)((w >> 22) & 0x3);
    const int opc   = (int)((w >> 29) & 0x3);
    const int nbit  = (int)((w >> 21) & 1);
    const int sbit  = (int)((w >> 29) & 1);
    const int op    = (int)((w >> 30) & 1);

    static const char* kShift[4] = {"lsl", "lsr", "asr", "ror"};
    char r[3][8];
    for (int i = 0; i < 3; i++) {
        int id = (i == 0) ? rd : (i == 1) ? rn : rm;
        snprintf(r[i], sizeof(r[i]), "%c%d", sf ? 'x' : 'w', id);
    }

    if (cls == 0x0A) {
        static const char* kLog[4][2] = {
            {"and", "bic"}, {"orr", "orn"}, {"eor", "eon"}, {"ands", "bics"}};
        mnem = kLog[opc][nbit];
    } else {
        mnem = (op == 0) ? (sbit ? "adds" : "add") : (sbit ? "subs" : "sub");
    }

    char buf[128];
    if (imm6 != 0)
        snprintf(buf, sizeof(buf), "%s, %s, %s, %s #%d", r[0], r[1], r[2], kShift[shf], imm6);
    else
        snprintf(buf, sizeof(buf), "%s, %s, %s", r[0], r[1], r[2]);
    ops = buf;
    (void)sf;
    return true;
}

// 逐 4 字节槽位**独立**解码：解不出来的槽位留空，绝不中断后面的槽位。
// 数据页（ELF 表、字符串、浮点常量）里夹着非法字是常态，用 Disassemble 会
// 在第一个非法字处整体停下，导致整页汇编全是空的——内存页 "--" 就是这么来的。
// AArch64 指令定长 4 字节，按槽位推进不会错位。
inline bool DisassembleSparse(Arch arch, const uint8_t* code, size_t size,
                              uint64_t base, std::vector<Insn>& out,
                              bool allowLenient = false) {
    out.clear();
    if (!code || size < 4) return false;

    static std::mutex g_mtx;
    static csh g_a64 = 0;
    static csh g_arm = 0;
    std::lock_guard<std::mutex> lk(g_mtx);
    csh handle = 0;
    if (arch == Arch::Arm) {
        if (g_arm == 0 &&
            cs_open(CS_ARCH_ARM, CS_MODE_ARM, &g_arm) != CS_ERR_OK) return false;
        handle = g_arm;
    } else {
        if (g_a64 == 0 &&
            cs_open(CS_ARCH_AARCH64, CS_MODE_LITTLE_ENDIAN, &g_a64) != CS_ERR_OK)
            return false;
        handle = g_a64;
    }

    cs_insn* insn = cs_malloc(handle);
    if (!insn) return false;

    bool any = false;
    for (size_t off = 0; off + 4 <= size; ) {
        const uint8_t* p = code + off;
        size_t remaining = size - off;
        uint64_t addr = base + off;
        if (cs_disasm_iter(handle, &p, &remaining, &addr, insn)) {
            Insn it;
            it.addr = insn->address;
            it.size = insn->size;
            if (it.size > sizeof(it.bytes)) it.size = sizeof(it.bytes);
            if (it.size) memcpy(it.bytes, insn->bytes, it.size);
            it.mnemonic = insn->mnemonic;
            it.op_str = insn->op_str;
            out.push_back(std::move(it));
            any = true;
        } else if (allowLenient && off + 4 <= size) {
            // capstone 拒绝时看是不是"只差移位量越界"的编码，照 GG 的口径补解
            uint32_t w = 0;
            memcpy(&w, code + off, 4);
            std::string m, o;
            if (LenientDecodeWord(w, m, o)) {
                Insn it;
                it.addr = base + off;
                it.size = 4;
                memcpy(it.bytes, code + off, 4);
                it.mnemonic = m;
                it.op_str = o;
                it.lenient = true;      // 标记：架构上不合法，UI 标红
                out.push_back(std::move(it));
                any = true;
            }
        }
        off += 4;   // 不管解没解出来，都推进一个槽位
    }

    cs_free(insn, 1);
    return any;
}

} // 命名空间 udt_disasm
