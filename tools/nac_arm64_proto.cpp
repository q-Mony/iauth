// SPDX-License-Identifier: GPL-3.0-or-later
// Host macOS prototype: extract macOS 27.0.1 (26A434) AppleAccount.framework
// from Apple's pinned restore IPSW via iOSStore's MIT assets/sap engine,
// locate AAAbsintheContext's NAC C entrypoints, resolve shared-cache symbols,
// and run live Absinthe/NAC (f0 07) inside Unicorn ARM64.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "assets/dyld_cache.h"
#include "assets/dyld_export.h"
#include "assets/sap_archive.h"
#include "assets/sap_remote.h"
#include "assets/sap_system_os.h"
#include "core/bytes.h"
#include "core/crypto.h"
#include "core/error.h"
#include "core/http.h"
#include "core/operation.h"
#include "emu/unicorn_engine.h"
#include "platform/host/host_platform.h"
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <cinttypes>
#include <ctime>
#include "sap/machimage.h"
#include "sap/sap_machine.h"
#include "sap/sap_prelinked.h"
#include "sap/sap_shims.h"
#include "core/strings.h"

namespace {

using namespace ipa;
using namespace ipa::assets::detail;

constexpr const char* kAppleAccountPath =
    "/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount";
constexpr const char* kCacheFile = "build/host-nac/cache/AppleAccount";

struct MachOSection {
    std::string segname;
    std::string sectname;
    uint64_t addr = 0;
    uint64_t size = 0;
    uint32_t offset = 0;
    uint32_t flags = 0;
};

struct MachOSegment {
    std::string name;
    uint64_t vmaddr = 0;
    uint64_t vmsize = 0;
    uint64_t fileoff = 0;
    uint64_t filesize = 0;
    std::vector<MachOSection> sections;
};

struct ParsedMachO {
    Bytes data;
    std::vector<MachOSegment> segments;
    uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;

    bool vm_to_file(uint64_t vm, uint64_t& off) const {
        for (const auto& s : segments) {
            if (vm >= s.vmaddr && vm < s.vmaddr + s.filesize) {
                off = s.fileoff + (vm - s.vmaddr);
                return off < data.size();
            }
        }
        return false;
    }

    bool read_u32_vm(uint64_t vm, uint32_t& out) const {
        uint64_t off = 0;
        if (!vm_to_file(vm, off) || off + 4 > data.size()) return false;
        out = le32(data.data() + off);
        return true;
    }

    bool read_u64_vm(uint64_t vm, uint64_t& out) const {
        uint64_t off = 0;
        if (!vm_to_file(vm, off) || off + 8 > data.size()) return false;
        out = le64(data.data() + off);
        return true;
    }

    bool read_cstr_vm(uint64_t vm, std::string& out) const {
        uint64_t off = 0;
        if (!vm_to_file(vm, off)) return false;
        out.clear();
        for (size_t i = 0; i < 512 && off + i < data.size(); ++i) {
            uint8_t c = data[off + i];
            if (c == 0) return true;
            if (c < 0x20 || c > 0x7e) return false;
            out.push_back(char(c));
        }
        return false;
    }

    const MachOSection* find_section(std::string_view seg, std::string_view sect) const {
        for (const auto& s : segments) {
            if (!seg.empty() && s.name != seg) continue;
            for (const auto& sc : s.sections) {
                if (sc.sectname == sect) return &sc;
            }
        }
        return nullptr;
    }

    bool in_text(uint64_t vm) const {
        for (const auto& s : segments) {
            if (s.name == "__TEXT") return vm >= s.vmaddr && vm < s.vmaddr + s.vmsize;
        }
        return false;
    }
};

std::string read_fixed_str(const uint8_t* p, size_t n) {
    size_t len = 0;
    while (len < n && p[len] != 0) ++len;
    return std::string(reinterpret_cast<const char*>(p), len);
}

ParsedMachO parse_macho(Bytes data) {
    ParsedMachO m;
    m.data = std::move(data);
    if (m.data.size() < 32 || le32(m.data.data()) != 0xfeedfacf) bail("not 64-bit Mach-O");
    uint32_t ncmds = le32(m.data.data() + 16);
    uint32_t sizeofcmds = le32(m.data.data() + 20);
    size_t cur = 32;
    for (uint32_t i = 0; i < ncmds && cur + 8 <= 32 + sizeofcmds; ++i) {
        uint32_t cmd = le32(m.data.data() + cur);
        uint32_t cmdsize = le32(m.data.data() + cur + 4);
        if (cmd == 0x19 && cmdsize >= 72) {
            MachOSegment seg;
            seg.name = read_fixed_str(m.data.data() + cur + 8, 16);
            seg.vmaddr = le64(m.data.data() + cur + 24);
            seg.vmsize = le64(m.data.data() + cur + 32);
            seg.fileoff = le64(m.data.data() + cur + 40);
            seg.filesize = le64(m.data.data() + cur + 48);
            uint32_t nsects = le32(m.data.data() + cur + 64);
            for (uint32_t j = 0; j < nsects; ++j) {
                size_t so = cur + 72 + size_t(j) * 80;
                MachOSection sc;
                sc.sectname = read_fixed_str(m.data.data() + so, 16);
                sc.segname = read_fixed_str(m.data.data() + so + 16, 16);
                sc.addr = le64(m.data.data() + so + 32);
                sc.size = le64(m.data.data() + so + 40);
                sc.offset = le32(m.data.data() + so + 48);
                sc.flags = le32(m.data.data() + so + 64);
                seg.sections.push_back(std::move(sc));
            }
            m.segments.push_back(std::move(seg));
        } else if (cmd == 2 && cmdsize >= 24) {
            m.symoff = le32(m.data.data() + cur + 8);
            m.nsyms = le32(m.data.data() + cur + 12);
            m.stroff = le32(m.data.data() + cur + 16);
            m.strsize = le32(m.data.data() + cur + 20);
        }
        cur += cmdsize;
    }
    return m;
}

Bytes read_file_bytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) bail("cannot open " + path);
    std::streamsize sz = in.tellg();
    in.seekg(0, std::ios::beg);
    Bytes buf(static_cast<size_t>(sz));
    if (sz > 0 && !in.read(reinterpret_cast<char*>(buf.data()), sz)) bail("failed to read " + path);
    return buf;
}

void write_file_bytes(const std::string& path, BytesView data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) bail("cannot write " + path);
    if (!data.empty()) out.write(reinterpret_cast<const char*>(data.data()), std::streamsize(data.size()));
    if (!out) bail("write failed for " + path);
}

int cmd_extract() {
    ipa::host::ensure_curl_client();
    auto t0 = std::chrono::steady_clock::now();
    uint64_t b0 = fetched_bytes();
    uint64_t r0 = range_requests();

    std::cout << "Opening pinned macOS 27.0.1 (26A434) restore archive...\n";
    PinnedRestore restore = PinnedRestore::open();
    std::cout << "Opening SystemOS shared cache...\n";
    SystemOsCache system_os = SystemOsCache::open(restore);
    std::cout << "Exporting " << kAppleAccountPath << "...\n";
    Bytes exported = export_image(system_os, kAppleAccountPath);

    auto t1 = std::chrono::steady_clock::now();
    double secs = std::chrono::duration<double>(t1 - t0).count();
    double mb = double(fetched_bytes() - b0) / 1e6;
    uint64_t reqs = range_requests() - r0;
    std::string sha = crypto::sha256_hex(exported);

    write_file_bytes(kCacheFile, exported);
    std::cout << "Exported AppleAccount:\n"
              << "  file: " << kCacheFile << "\n"
              << "  size: " << exported.size() << " bytes (" << std::fixed << std::setprecision(2)
              << double(exported.size()) / (1024.0 * 1024.0) << " MiB)\n"
              << "  sha256: " << sha << "\n"
              << "  downloaded: " << std::setprecision(2) << mb << " MB in " << reqs
              << " HTTP Range requests (" << std::setprecision(1) << secs << " s)\n";
    return 0;
}

// Strip arm64e high pointer bits / PAC if any remain (normal dyld slide v5 strips them)
uint64_t strip_ptr(uint64_t v) { return v & 0x0000'ffff'ffff'ffffULL; }

void scan_method_calls(const ParsedMachO& m, const std::string& label, uint64_t imp) {
    std::cout << "  Calls from " << label << " @ 0x" << std::hex << imp << std::dec << ":\n";
    for (uint64_t i = 0; i < 160; ++i) {
        uint64_t pc = imp + i * 4;
        uint32_t insn = 0;
        if (!m.read_u32_vm(pc, insn)) break;
        // BL imm26: 1001 01xx ...
        if ((insn & 0xfc000000u) == 0x94000000u || (insn & 0xfc000000u) == 0x14000000u) {
            bool is_bl = (insn & 0x80000000u) != 0;
            int32_t imm26 = int32_t(insn & 0x03ffffffu);
            if (imm26 & 0x02000000) imm26 |= ~0x03ffffff;
            uint64_t target = uint64_t(int64_t(pc) + int64_t(imm26) * 4);
            std::cout << "    +0x" << std::hex << (i * 4) << " " << (is_bl ? "BL" : "B ")
                      << " 0x" << target << (m.in_text(target) ? " [in AppleAccount]" : " [EXTERNAL]")
                      << std::dec << "\n";
        }
        // RET / RETAB / RETAA
        if (insn == 0xd65f03c0u || insn == 0xd65f0fffu || insn == 0xd65f0bffu) {
            if (i > 4) break;
        }
    }
}

// Trace reachable internal code from entrypoints and list all external branch targets & GOT/stub targets.
void analyze_reachability(const ParsedMachO& m, const std::vector<uint64_t>& roots) {
    std::set<uint64_t> visited_funcs;
    std::vector<uint64_t> queue = roots;
    std::set<uint64_t> ext_calls;
    std::set<uint64_t> stub_targets;

    const MachOSection* auth_stubs = m.find_section("__TEXT", "__auth_stubs");
    const MachOSection* stubs = m.find_section("__TEXT", "__stubs");
    auto is_stub = [&](uint64_t addr) -> bool {
        if (auth_stubs && addr >= auth_stubs->addr && addr < auth_stubs->addr + auth_stubs->size) return true;
        if (stubs && addr >= stubs->addr && addr < stubs->addr + stubs->size) return true;
        return false;
    };

    // Decode a typical arm64e auth_stub: adrp x17, ...; add x17, x17, #off; ldr x16, [x17]; braa x16, x17
    // or plain stub: adrp x16, ...; ldr x16, [x16, #off]; br x16
    auto decode_stub_got = [&](uint64_t stub_pc) -> std::pair<uint64_t, uint64_t> {
        uint32_t i0 = 0, i1 = 0, i2 = 0;
        if (!m.read_u32_vm(stub_pc, i0) || !m.read_u32_vm(stub_pc + 4, i1) || !m.read_u32_vm(stub_pc + 8, i2))
            return {0, 0};
        if ((i0 & 0x9f000000u) == 0x90000000u) {
            uint64_t immlo = (i0 >> 29) & 3;
            uint64_t immhi = (i0 >> 5) & 0x7ffff;
            int64_t imm = int64_t((immhi << 2) | immlo);
            if (imm & (1LL << 20)) imm |= ~((1LL << 21) - 1);
            uint64_t page = (stub_pc & ~0xfffULL) + uint64_t(imm << 12);
            uint64_t slot = 0;
            // ADD Xd, Xn, #imm12
            if ((i1 & 0xffc00000u) == 0x91000000u) {
                uint64_t imm12 = (i1 >> 10) & 0xfff;
                slot = page + imm12;
            } else if ((i1 & 0xffc00000u) == 0xf9400000u) {
                // LDR Xt, [Xn, #imm12*8]
                uint64_t imm12 = (i1 >> 10) & 0xfff;
                slot = page + imm12 * 8;
            }
            if (slot != 0) {
                uint64_t val = 0;
                if (m.read_u64_vm(slot, val)) return {slot, strip_ptr(val)};
                return {slot, 0};
            }
        }
        return {0, 0};
    };

    // Walk functions using simple linear scan bounded by RET/next-function heuristics (up to 4096 insns per func)
    while (!queue.empty()) {
        uint64_t fn = queue.back();
        queue.pop_back();
        if (!visited_funcs.insert(fn).second) continue;
        if (!m.in_text(fn)) {
            ext_calls.insert(fn);
            continue;
        }
        if (is_stub(fn)) {
            auto [slot, target] = decode_stub_got(fn);
            if (target != 0) stub_targets.insert(target);
            continue;
        }
        // Scan up to 16384 instructions, tracking max forward branch target inside function
        uint64_t max_pc = fn + 16;
        for (uint64_t i = 0; i < 16384; ++i) {
            uint64_t pc = fn + i * 4;
            uint32_t insn = 0;
            if (!m.read_u32_vm(pc, insn)) break;
            // Conditional branch B.cond / CBZ / CBNZ / TBZ / TBNZ
            if ((insn & 0xff000010u) == 0x54000000u || (insn & 0x7e000000u) == 0x34000000u) {
                int32_t imm19 = int32_t((insn >> 5) & 0x7ffffu);
                if (imm19 & 0x40000) imm19 |= ~0x7ffff;
                uint64_t t = uint64_t(int64_t(pc) + int64_t(imm19) * 4);
                if (t > max_pc && t < fn + 0x40000) max_pc = t;
            } else if ((insn & 0x7e000000u) == 0x36000000u) {
                int32_t imm14 = int32_t((insn >> 5) & 0x3fffu);
                if (imm14 & 0x2000) imm14 |= ~0x3fff;
                uint64_t t = uint64_t(int64_t(pc) + int64_t(imm14) * 4);
                if (t > max_pc && t < fn + 0x40000) max_pc = t;
            } else if ((insn & 0xfc000000u) == 0x94000000u) {
                // BL
                int32_t imm26 = int32_t(insn & 0x03ffffffu);
                if (imm26 & 0x02000000) imm26 |= ~0x03ffffff;
                uint64_t t = uint64_t(int64_t(pc) + int64_t(imm26) * 4);
                if (is_stub(t)) {
                    auto [slot, target] = decode_stub_got(t);
                    if (target != 0) stub_targets.insert(target);
                } else if (m.in_text(t)) {
                    if (!visited_funcs.count(t)) queue.push_back(t);
                } else {
                    ext_calls.insert(t);
                }
            } else if ((insn & 0xfc000000u) == 0x14000000u) {
                // B
                int32_t imm26 = int32_t(insn & 0x03ffffffu);
                if (imm26 & 0x02000000) imm26 |= ~0x03ffffff;
                uint64_t t = uint64_t(int64_t(pc) + int64_t(imm26) * 4);
                if (is_stub(t)) {
                    auto [slot, target] = decode_stub_got(t);
                    if (target != 0) stub_targets.insert(target);
                } else if (!m.in_text(t)) {
                    ext_calls.insert(t);
                } else if (t > pc && t < fn + 0x40000) {
                    if (t > max_pc) max_pc = t;
                } else if (t < fn || t >= fn + 0x40000) {
                    // tail call to another internal function
                    if (!visited_funcs.count(t)) queue.push_back(t);
                }
            }
            if ((insn == 0xd65f03c0u || insn == 0xd65f0fffu || insn == 0xd65f0bffu) && pc >= max_pc) {
                break;
            }
        }
    }
    std::cout << "\nReachability from " << roots.size() << " root(s): "
              << visited_funcs.size() << " internal funcs, "
              << ext_calls.size() << " direct external targets, "
              << stub_targets.size() << " stub targets:\n";
    for (uint64_t t : ext_calls) std::cout << "  EXT  0x" << std::hex << t << std::dec << "\n";
    for (uint64_t t : stub_targets) std::cout << "  STUB 0x" << std::hex << t << std::dec << "\n";
}

int cmd_inspect(const std::vector<uint64_t>& trace_roots) {
    ParsedMachO m = parse_macho(read_file_bytes(kCacheFile));
    std::cout << "Segments (" << m.segments.size() << "):\n";
    for (const auto& s : m.segments) {
        std::cout << "  " << std::left << std::setw(14) << s.name
                  << " vm=0x" << std::hex << s.vmaddr << ".." << (s.vmaddr + s.vmsize)
                  << " vmsz=0x" << s.vmsize << " fileoff=0x" << s.fileoff
                  << " filesz=0x" << s.filesize << std::dec << "\n";
    }

    // Search LC_SYMTAB for Absinthe / NAC symbols
    std::cout << "\nMatching symbols in LC_SYMTAB (nsyms=" << m.nsyms << "):\n";
    size_t matched = 0;
    for (uint32_t i = 0; i < m.nsyms; ++i) {
        size_t o = size_t(m.symoff) + size_t(i) * 16;
        if (o + 16 > m.data.size()) break;
        uint32_t strx = le32(m.data.data() + o);
        uint64_t val = le64(m.data.data() + o + 8);
        if (strx >= m.strsize) continue;
        size_t so = size_t(m.stroff) + strx;
        std::string name;
        while (so < m.data.size() && m.data[so] != 0) name.push_back(char(m.data[so++]));
        if (name.find("Absinthe") != std::string::npos || name.find("NAC") != std::string::npos ||
            name.find("TgBfoO2wtF5L") != std::string::npos || name.find("R6XtwiyjL3q2") != std::string::npos ||
            name.find("cao1NI5PNJBn") != std::string::npos) {
            std::cout << "  0x" << std::hex << val << std::dec << " " << name << "\n";
            ++matched;
        }
    }
    if (matched == 0) std::cout << "  (none)\n";

    // Parse __objc_classlist to find AAAbsintheContext
    const MachOSection* classlist = m.find_section("__DATA_CONST", "__objc_classlist");
    if (!classlist) classlist = m.find_section("__DATA", "__objc_classlist");
    if (classlist) {
        std::cout << "\nScanning __objc_classlist (" << (classlist->size / 8) << " classes)...\n";
        for (uint64_t off = 0; off + 8 <= classlist->size; off += 8) {
            uint64_t cls_vm = 0;
            if (!m.read_u64_vm(classlist->addr + off, cls_vm)) continue;
            cls_vm = strip_ptr(cls_vm);
            // objc_class_t: isa(0), superclass(8), cache(16,24), bits(32)
            uint64_t bits = 0;
            if (!m.read_u64_vm(cls_vm + 32, bits)) continue;
            uint64_t ro_vm = strip_ptr(bits & ~7ULL);
            // class_ro_t: flags(0), instStart(4), instSize(8), reserved(12), ivarLayout(16), name(24), baseMethods(32)
            uint64_t name_vm = 0, methods_vm = 0;
            if (!m.read_u64_vm(ro_vm + 24, name_vm)) continue;
            name_vm = strip_ptr(name_vm);
            std::string cls_name;
            if (!m.read_cstr_vm(name_vm, cls_name)) continue;
            if (cls_name != "AAAbsintheContext") continue;

            std::cout << "Found class " << cls_name << " @ 0x" << std::hex << cls_vm
                      << " ro=0x" << ro_vm << std::dec << "\n";
            if (!m.read_u64_vm(ro_vm + 32, methods_vm)) continue;
            methods_vm = strip_ptr(methods_vm);
            if (!methods_vm) continue;
            uint32_t entsize_flags = 0, count = 0;
            m.read_u32_vm(methods_vm, entsize_flags);
            m.read_u32_vm(methods_vm + 4, count);
            bool is_small = (entsize_flags & 0x80000000u) != 0;
            bool is_direct = (entsize_flags & 0x40000000u) != 0;
            uint32_t entsize = entsize_flags & 0x0000ffffu;
            std::cout << "  method_list @ 0x" << std::hex << methods_vm
                      << " flags=0x" << entsize_flags << " entsize=" << std::dec << entsize
                      << " count=" << count << " small=" << is_small << " direct=" << is_direct << "\n";
            for (uint32_t k = 0; k < count; ++k) {
                uint64_t ent = methods_vm + 8 + uint64_t(k) * entsize;
                std::string sel;
                uint64_t imp = 0;
                if (is_small) {
                    uint32_t r0 = 0, r1 = 0, r2 = 0;
                    m.read_u32_vm(ent, r0);
                    m.read_u32_vm(ent + 4, r1);
                    m.read_u32_vm(ent + 8, r2);
                    uint64_t name_ref = uint64_t(int64_t(ent) + int64_t(int32_t(r0)));
                    imp = uint64_t(int64_t(ent + 8) + int64_t(int32_t(r2)));
                    if (is_direct) {
                        m.read_cstr_vm(name_ref, sel);
                    } else {
                        uint64_t sel_ptr = 0;
                        if (m.read_u64_vm(name_ref, sel_ptr)) m.read_cstr_vm(strip_ptr(sel_ptr), sel);
                    }
                    if (sel.empty()) {
                        // In dyld shared cache, selector string may live in shared cache selector pool!
                        std::ostringstream os;
                        os << "<shared_sel@0x" << std::hex << name_ref << ">";
                        sel = os.str();
                    }
                } else {
                    uint64_t p0 = 0, p2 = 0;
                    m.read_u64_vm(ent, p0);
                    m.read_u64_vm(ent + 16, p2);
                    m.read_cstr_vm(strip_ptr(p0), sel);
                    imp = strip_ptr(p2);
                }
                std::cout << "  method[" << k << "] " << sel << " -> IMP 0x" << std::hex << imp << std::dec << "\n";
                scan_method_calls(m, sel, imp);
            }
        }
    }

    if (!trace_roots.empty()) {
        // Build symbol table map for AppleAccount
        std::map<uint64_t, std::string> symmap;
        for (uint32_t i = 0; i < m.nsyms; ++i) {
            size_t o = size_t(m.symoff) + size_t(i) * 16;
            if (o + 16 > m.data.size()) break;
            uint32_t strx = le32(m.data.data() + o);
            uint64_t val = le64(m.data.data() + o + 8);
            if (val == 0 || strx >= m.strsize) continue;
            size_t so = size_t(m.stroff) + strx;
            std::string name;
            while (so < m.data.size() && m.data[so] != 0) name.push_back(char(m.data[so++]));
            if (!name.empty()) symmap.emplace(val, std::move(name));
        }
        for (uint64_t r : trace_roots) {
            auto it = symmap.find(r);
            std::string lbl = it != symmap.end() ? it->second : "<fn>";
            std::cout << "\nDirect calls from " << lbl << " @ 0x" << std::hex << r << std::dec << ":\n";
            for (uint64_t i = 0; i < 160; ++i) {
                uint64_t pc = r + i * 4;
                uint32_t insn = 0;
                if (!m.read_u32_vm(pc, insn)) break;
                if ((insn & 0xfc000000u) == 0x94000000u || (insn & 0xfc000000u) == 0x14000000u) {
                    bool is_bl = (insn & 0x80000000u) != 0;
                    int32_t imm26 = int32_t(insn & 0x03ffffffu);
                    if (imm26 & 0x02000000) imm26 |= ~0x03ffffff;
                    uint64_t target = uint64_t(int64_t(pc) + int64_t(imm26) * 4);
                    auto sit = symmap.find(target);
                    std::cout << "  +0x" << std::hex << (i * 4) << " " << (is_bl ? "BL" : "B ")
                              << " 0x" << target << " "
                              << (sit != symmap.end() ? sit->second : (m.in_text(target) ? "[in AppleAccount]" : "[EXTERNAL]"))
                              << std::dec << "\n";
                }
                if (insn == 0xd65f03c0u || insn == 0xd65f0fffu || insn == 0xd65f0bffu) {
                    if (i > 1) break;
                }
            }
        }
        analyze_reachability(m, trace_roots);
    }
    return 0;
}

// Resolve a list of shared-cache addresses using 26A434's SystemOsCache directly!
int cmd_resolve(const std::vector<uint64_t>& addrs) {
    ipa::host::ensure_curl_client();
    PinnedRestore restore = PinnedRestore::open();
    SystemOsCache cache = SystemOsCache::open(restore);

    // Read primary dyld cache image table from member ""
    uint8_t hdr[568];
    cache.read_member_at("", 0, MutableBytesView(hdr, sizeof(hdr)));
    uint32_t images_off = le32(hdr + 448);
    uint32_t images_cnt = le32(hdr + 452);
    Bytes img_tbl(size_t(images_cnt) * 32);
    cache.read_member_at("", images_off, img_tbl);

    struct ImgInfo {
        uint64_t addr;
        std::string path;
    };
    std::vector<ImgInfo> images;
    images.reserve(images_cnt);
    for (uint32_t i = 0; i < images_cnt; ++i) {
        uint64_t a = le64(img_tbl.data() + size_t(i) * 32);
        uint32_t poff = le32(img_tbl.data() + size_t(i) * 32 + 24);
        uint8_t pbuf[256] = {};
        cache.read_member_at("", poff, MutableBytesView(pbuf, sizeof(pbuf)));
        size_t len = 0;
        while (len < sizeof(pbuf) && pbuf[len] != 0) ++len;
        images.push_back({a, std::string(reinterpret_cast<char*>(pbuf), len)});
    }
    std::sort(images.begin(), images.end(), [](const ImgInfo& a, const ImgInfo& b) { return a.addr < b.addr; });

    // Cache exported Mach-O symtabs per image path
    std::map<std::string, std::vector<std::pair<uint64_t, std::string>>> sym_cache;

    auto load_syms = [&](const std::string& path) -> const std::vector<std::pair<uint64_t, std::string>>& {
        auto it = sym_cache.find(path);
        if (it != sym_cache.end()) return it->second;
        std::vector<std::pair<uint64_t, std::string>> syms;
        try {
            auto [img_addr, layout] = cache.image_layout(path);
            // Check __LINKEDIT suffix
            uint64_t le_addr = 0;
            for (const auto& seg : layout.segments) {
                if (seg.name == "__LINKEDIT") le_addr = seg.address;
            }
            std::string suffix = cache.member_suffix_for_address(le_addr);
            // Read LC_DYLD_EXPORTS_TRIE
            if (auto trie_cmd = layout.first_command(0x80000033u)) {
                uint32_t off = le32(trie_cmd->data() + 8);
                uint32_t sz = le32(trie_cmd->data() + 12);
                Bytes trie(sz);
                if (sz) cache.read_member_at(suffix, off, trie);
                // Walk trie for all symbols (including non-reexports)
                std::function<void(size_t, std::string)> walk = [&](size_t at, std::string prefix) {
                    if (at >= trie.size()) return;
                    size_t c = at;
                    auto read_uleb = [&]() -> uint64_t {
                        uint64_t r = 0;
                        for (unsigned sh = 0; sh <= 63 && c < trie.size(); sh += 7) {
                            uint8_t b = trie[c++];
                            r |= uint64_t(b & 0x7f) << sh;
                            if ((b & 0x80) == 0) return r;
                        }
                        return r;
                    };
                    uint64_t term = read_uleb();
                    size_t term_end = c + size_t(term);
                    if (term != 0 && term_end <= trie.size()) {
                        uint64_t flags = read_uleb();
                        if ((flags & 0x08) == 0) {
                            if (flags & 0x10) (void)read_uleb();
                            uint64_t off_val = read_uleb();
                            syms.emplace_back(img_addr + off_val, prefix);
                        }
                    }
                    c = term_end;
                    if (c >= trie.size()) return;
                    uint8_t children = trie[c++];
                    for (uint8_t k = 0; k < children && c < trie.size(); ++k) {
                        std::string edge;
                        while (c < trie.size() && trie[c] != 0) edge.push_back(char(trie[c++]));
                        if (c < trie.size()) ++c;
                        uint64_t next = read_uleb();
                        walk(size_t(next), prefix + edge);
                    }
                };
                walk(0, "");
            }
            std::sort(syms.begin(), syms.end());
        } catch (const std::exception& e) {
            std::cerr << "  warn loading " << path << ": " << e.what() << "\n";
        }
        return sym_cache.emplace(path, std::move(syms)).first->second;
    };

    auto read_slide_ptr = [&](uint64_t slot) -> uint64_t {
        try {
            auto [suffix, mapping] = cache.mapping_for_address(slot);
            uint8_t raw8[8] = {};
            cache.read_vm_region(slot, MutableBytesView(raw8, 8));
            uint64_t raw = le64(raw8);
            if (raw == 0) return 0;
            if (mapping.slide_info_size >= 24) {
                uint8_t shdr[24] = {};
                cache.read_member_at(suffix, mapping.slide_info_offset, MutableBytesView(shdr, 24));
                if (le32(shdr) == 5) {
                    uint64_t value_add = le64(shdr + 16);
                    return strip_ptr(value_add + (raw & ((uint64_t(1) << 34) - 1)));
                }
            }
            return strip_ptr(raw);
        } catch (...) {
            return 0;
        }
    };

    // Follow dyld shared-cache branch islands / auth stubs up to 3 hops.
    auto follow_stub = [&](uint64_t addr) -> uint64_t {
        if (addr >= 0x1d0000000ULL) {
            uint64_t p = read_slide_ptr(addr);
            return p ? p : addr;
        }
        for (int hop = 0; hop < 3; ++hop) {
            uint8_t code[16] = {};
            try {
                cache.read_vm_region(addr, MutableBytesView(code, sizeof(code)));
            } catch (...) {
                break;
            }
            uint32_t i0 = le32(code);
            uint32_t i1 = le32(code + 4);
            uint32_t i2 = le32(code + 8);
            // Direct B imm26
            if ((i0 & 0xfc000000u) == 0x14000000u) {
                int32_t imm26 = int32_t(i0 & 0x03ffffffu);
                if (imm26 & 0x02000000) imm26 |= ~0x03ffffff;
                addr = uint64_t(int64_t(addr) + int64_t(imm26) * 4);
                continue;
            }
            // ADRP Xd, page + ADD/LDR
            if ((i0 & 0x9f000000u) == 0x90000000u) {
                uint64_t immlo = (i0 >> 29) & 3;
                uint64_t immhi = (i0 >> 5) & 0x7ffff;
                int64_t imm = int64_t((immhi << 2) | immlo);
                if (imm & (1LL << 20)) imm |= ~((1LL << 21) - 1);
                uint64_t page = (addr & ~0xfffULL) + uint64_t(imm << 12);
                if ((i1 & 0xffc00000u) == 0x91000000u && (i2 & 0xfffffc1fu) == 0xd61f0000u) {
                    uint64_t imm12 = (i1 >> 10) & 0xfff;
                    addr = page + imm12;
                    continue;
                }
                uint64_t slot = 0;
                if ((i1 & 0xffc00000u) == 0x91000000u && (i2 & 0xffc00000u) == 0xf9400000u) {
                    uint64_t imm12 = (i1 >> 10) & 0xfff;
                    slot = page + imm12;
                } else if ((i1 & 0xffc00000u) == 0xf9400000u) {
                    uint64_t imm12 = (i1 >> 10) & 0xfff;
                    slot = page + imm12 * 8;
                }
                if (slot != 0) {
                    uint64_t target = read_slide_ptr(slot);
                    if (target != 0) {
                        addr = target;
                        continue;
                    }
                }
            }
            break;
        }
        return addr;
    };

    for (uint64_t orig_addr : addrs) {
        uint64_t addr = follow_stub(orig_addr);
        // Also try reading C string at addr if it looks like selector / data!
        uint8_t sample[64] = {};
        bool readable = false;
        try {
            cache.read_vm_region(addr, MutableBytesView(sample, sizeof(sample)));
            readable = true;
        } catch (...) {
        }

        // Find owning image (largest img.addr <= addr)
        auto it = std::upper_bound(images.begin(), images.end(), addr,
                                   [](uint64_t v, const ImgInfo& img) { return v < img.addr; });
        std::string owner = "<outside-text>";
        uint64_t owner_base = 0;
        if (it != images.begin()) {
            --it;
            if (addr - it->addr < 0x10000000ULL) {
                owner = it->path;
                owner_base = it->addr;
            }
        }
        std::cout << "0x" << std::hex << orig_addr;
        if (addr != orig_addr) std::cout << " => 0x" << addr;
        std::cout << std::dec << " -> ";
        if (owner != "<outside-text>") {
            const auto& syms = load_syms(owner);
            auto sit = std::upper_bound(syms.begin(), syms.end(), addr,
                                        [](uint64_t v, const auto& p) { return v < p.first; });
            if (sit != syms.begin()) {
                --sit;
                std::cout << sit->second << " +0x" << std::hex << (addr - sit->first) << std::dec
                          << " (" << owner << ")";
            } else {
                std::cout << owner << " +0x" << std::hex << (addr - owner_base) << std::dec;
            }
        } else {
            // Search key data-exporting system dylibs for data globals!
            static bool loaded_sys_data = false;
            static std::vector<std::pair<uint64_t, std::string>> sys_data_syms;
            if (!loaded_sys_data) {
                loaded_sys_data = true;
                for (const char* p : {
                         "/usr/lib/system/libsystem_c.dylib",
                         "/usr/lib/system/libsystem_kernel.dylib",
                         "/usr/lib/system/libsystem_platform.dylib",
                         "/usr/lib/system/libsystem_pthread.dylib",
                         "/usr/lib/system/libsystem_malloc.dylib",
                         "/usr/lib/system/libdispatch.dylib",
                         "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
                         "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit",
                         "/System/Library/Frameworks/DiskArbitration.framework/Versions/A/DiskArbitration",
                     }) {
                    for (const auto& [sa, sn] : load_syms(p)) sys_data_syms.emplace_back(sa, sn);
                }
                std::sort(sys_data_syms.begin(), sys_data_syms.end());
            }
            auto dit = std::lower_bound(sys_data_syms.begin(), sys_data_syms.end(), addr,
                                        [](const auto& p, uint64_t v) { return p.first < v; });
            if (dit != sys_data_syms.end() && dit->first == addr) {
                std::cout << "DATA " << dit->second;
            } else {
                // Check if readable ASCII string (e.g. ObjC selector or data)
                std::string s;
                if (readable) {
                    for (size_t i = 0; i < sizeof(sample) && sample[i] != 0; ++i) {
                        if (sample[i] >= 0x20 && sample[i] <= 0x7e) s.push_back(char(sample[i]));
                        else { s.clear(); break; }
                    }
                }
                if (!s.empty()) {
                    std::cout << "cstr=\"" << s << "\"";
                } else if (readable) {
                    uint64_t q0 = le64(sample);
                    std::cout << "data qword=0x" << std::hex << q0 << std::dec;
                } else {
                    std::cout << "<unmapped>";
                }
            }
        }
        std::cout << "\n";
    }
    return 0;
}

Bytes b64_decode(std::string_view in) {
    static const int8_t kDec[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    };
    Bytes out;
    uint32_t val = 0;
    int bits = -8;
    for (unsigned char c : in) {
        int8_t d = kDec[c];
        if (d < 0) continue;
        val = (val << 6) | uint32_t(d);
        bits += 6;
        if (bits >= 0) {
            out.push_back(uint8_t((val >> bits) & 0xff));
            bits -= 8;
        }
    }
    return out;
}

std::string b64_encode(BytesView in) {
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    for (size_t i = 0; i < in.size(); i += 3) {
        uint32_t v = uint32_t(in[i]) << 16;
        if (i + 1 < in.size()) v |= uint32_t(in[i + 1]) << 8;
        if (i + 2 < in.size()) v |= uint32_t(in[i + 2]);
        out.push_back(kTbl[(v >> 18) & 63]);
        out.push_back(kTbl[(v >> 12) & 63]);
        out.push_back(i + 1 < in.size() ? kTbl[(v >> 6) & 63] : '=');
        out.push_back(i + 2 < in.size() ? kTbl[v & 63] : '=');
    }
    return out;
}

// Extra NAC-specific shims mounted at 0x0000'2100'0000'0000 on top of SapShims
struct NacExtraShims {
    static constexpr uint64_t kBase = 0x0000'2100'0000'0000ULL;
    static constexpr uint64_t kSize = 0x10000ULL;
    static constexpr uint64_t kSlotSize = 16;

    using Fn = std::function<void(const emu::HookContext&)>;
    std::map<std::string, uint64_t> by_name;
    std::vector<std::pair<std::string, Fn>> slots;
    sap::SapShims* base_shims = nullptr;
    uint64_t malloc_addr = 0;

    static std::string read_cstr(const emu::HookContext& ctx, uint64_t addr, size_t max_len = 4096) {
        if (addr == 0) return "<null>";
        std::string out;
        for (size_t off = 0; off < max_len;) {
            uint64_t p = addr + off;
            size_t chunk = std::min<size_t>(4096 - (p & 4095), max_len - off);
            Bytes b = ctx.mem_read(p, chunk);
            for (uint8_t c : b) {
                if (c == 0) return out;
                out.push_back(char(c));
            }
            off += chunk;
        }
        return out;
    }

    uint64_t add(const std::string& name, Fn fn) {
        auto it = by_name.find(name);
        if (it != by_name.end()) return it->second;
        uint64_t addr = kBase + slots.size() * kSlotSize;
        by_name.emplace(name, addr);
        slots.emplace_back(name, std::move(fn));
        return addr;
    }

    void install(emu::Engine& engine) {
        engine.mem_map(kBase, kSize);
        Bytes code(kSize, 0);
        for (size_t off = 0; off < kSize; off += kSlotSize) {
            store_le32(code.data() + off, 0xd65f'03c0u);  // RET
        }
        engine.mem_write(kBase, code);
        engine.add_code_hook(kBase, kBase + kSize - 1,
                             [this](const emu::HookContext& ctx, uint64_t addr, uint32_t) {
                                 uint64_t idx = (addr - kBase) / kSlotSize;
                                 if (idx >= slots.size()) bail("unknown extra shim slot");
                                 const auto& nm = slots[idx].first;
                                 if (nm != "_malloc_type_malloc" && nm != "___memcpy_chk" &&
                                     nm != "___memset_chk" && nm != "_strlen" &&
                                     nm != "__platform_strnlen" && nm != "___strcpy_chk") {
                                     std::cerr << "[trace] " << nm << " (LR=0x" << std::hex
                                               << ctx.reg_read(emu::REG_X30) << std::dec << ")\n";
                                 }
                                 slots[idx].second(ctx);
                             });
    }
};

int cmd_run(bool use_real_host) {
    ipa::host::ensure_curl_client();

    // Optional real-host IOKit/MG helpers (loaded dynamically on macOS, purely in-RAM, never logged!)
    using fn_IORegFromPath = uint32_t (*)(uint32_t, const char*);
    using fn_IORegCreateProp = void* (*)(uint32_t, void*, void*, uint32_t);
    using fn_IOObjRel = int (*)(uint32_t);
    using fn_CFStrCreate = void* (*)(void*, const char*, uint32_t);
    using fn_CFGetTID = unsigned long (*)(void*);
    using fn_CFTypeID = unsigned long (*)();
    using fn_CFDataLen = long (*)(void*);
    using fn_CFDataPtr = const uint8_t* (*)(void*);
    using fn_CFStrGetCStr = bool (*)(void*, char*, long, uint32_t);
    using fn_CFRel = void (*)(void*);
    using fn_MGCopy = void* (*)(void*);

    void* h_io = use_real_host ? dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY) : nullptr;
    void* h_cf = use_real_host ? dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY) : nullptr;
    void* h_mg = use_real_host ? dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY) : nullptr;
    auto real_io_from_path = h_io ? reinterpret_cast<fn_IORegFromPath>(dlsym(h_io, "IORegistryEntryFromPath")) : nullptr;
    auto real_io_prop = h_io ? reinterpret_cast<fn_IORegCreateProp>(dlsym(h_io, "IORegistryEntryCreateCFProperty")) : nullptr;
    auto real_io_rel = h_io ? reinterpret_cast<fn_IOObjRel>(dlsym(h_io, "IOObjectRelease")) : nullptr;
    auto real_cf_str = h_cf ? reinterpret_cast<fn_CFStrCreate>(dlsym(h_cf, "CFStringCreateWithCString")) : nullptr;
    auto real_cf_tid = h_cf ? reinterpret_cast<fn_CFGetTID>(dlsym(h_cf, "CFGetTypeID")) : nullptr;
    auto real_cf_data_tid = h_cf ? reinterpret_cast<fn_CFTypeID>(dlsym(h_cf, "CFDataGetTypeID")) : nullptr;
    auto real_cf_str_tid = h_cf ? reinterpret_cast<fn_CFTypeID>(dlsym(h_cf, "CFStringGetTypeID")) : nullptr;
    auto real_cf_data_len = h_cf ? reinterpret_cast<fn_CFDataLen>(dlsym(h_cf, "CFDataGetLength")) : nullptr;
    auto real_cf_data_ptr = h_cf ? reinterpret_cast<fn_CFDataPtr>(dlsym(h_cf, "CFDataGetBytePtr")) : nullptr;
    auto real_cf_str_cstr = h_cf ? reinterpret_cast<fn_CFStrGetCStr>(dlsym(h_cf, "CFStringGetCString")) : nullptr;
    auto real_cf_rel = h_cf ? reinterpret_cast<fn_CFRel>(dlsym(h_cf, "CFRelease")) : nullptr;
    auto real_mg_copy = h_mg ? reinterpret_cast<fn_MGCopy>(dlsym(h_mg, "MGCopyAnswer")) : nullptr;

    // 1. Fetch live cert from setup.icloud.com/setup/qualify/cert?ver=P3.13.0
    const std::string cert_cache = "build/host-nac/cache/cert.bin";
    Bytes cert;
    {
        auto req = http::Request::get("https://setup.icloud.com/setup/qualify/cert?ver=P3.13.0");
        auto resp = http::send(req, 1 << 20);
        if (resp.status != 200 || resp.body.empty()) {
            bail("qualify/cert failed: HTTP " + std::to_string(resp.status));
        }
        cert = std::move(resp.body);
        write_file_bytes(cert_cache, cert);
        std::cout << "Fetched live qualify/cert: " << cert.size() << " bytes\n";
    }

    // 2. Load AppleAccount image into Unicorn ARM64
    Bytes aa_bytes = read_file_bytes(kCacheFile);
    sap::Image image = sap::Image::open("AppleAccount", aa_bytes);
    uint64_t fn_init = image.export_address("_KxmB0CKvgWt", image.base());
    uint64_t fn_keyest = image.export_address("_nDYmeMqvWb", image.base());
    uint64_t fn_sign = image.export_address("_t1BoNctgaUu66", image.base());
    uint64_t fn_dispose = image.export_address("_IW1PcFszqNK", image.base());
    uint64_t fn_free = image.export_address("_Be81a395Bf0", image.base());
    std::cout << "Entrypoints: init=0x" << std::hex << fn_init
              << " keyest=0x" << fn_keyest
              << " sign=0x" << fn_sign
              << " dispose=0x" << fn_dispose
              << " free=0x" << fn_free << std::dec << "\n";

    sap::GuestMachine machine;
    sap::SapShims shims;
    shims.install(machine.engine());

    NacExtraShims extra;
    extra.base_shims = &shims;
    extra.malloc_addr = shims.resolve("_malloc");

    // Minimal CF handle table for CFString / CFData objects returned by IOKit shims
    struct CfObj {
        uint64_t type_id;  // 7 = CFString, 19 = CFData
        Bytes data;        // UTF-8 (without NUL) for CFString, raw bytes for CFData
    };
    std::map<uint64_t, CfObj> cf_objs;
    uint64_t next_cf_id = 0x70000001ULL;
    auto make_cf_string = [&](const std::string& s) -> uint64_t {
        uint64_t h = next_cf_id++;
        cf_objs[h] = {7, Bytes(s.begin(), s.end())};
        return h;
    };
    auto make_cf_data = [&](Bytes b) -> uint64_t {
        uint64_t h = next_cf_id++;
        cf_objs[h] = {19, std::move(b)};
        return h;
    };

    // Minimal IOKit handle -> path/service name map
    std::map<uint32_t, std::string> io_objs;
    uint32_t next_io_id = 0x3001;

    // Minimal corecrypto SHA-256 context map keyed by guest ctx pointer
    std::map<uint64_t, crypto::Sha256> sha256_ctxs;
    uint64_t sha256_di_addr = 0;

    // Map a small data page for kIOMainPortDefault, kCFAllocatorDefault, and fake ccdigest_info
    constexpr uint64_t kExtraDataBase = 0x0000'2101'0000'0000ULL;
    machine.engine().mem_map(kExtraDataBase, 4096);
    {
        Bytes z(4096, 0);
        machine.engine().mem_write(kExtraDataBase, z);
    }
    const uint64_t kIoMainPortValAddr = kExtraDataBase + 0x00;  // uint32_t = 0
    const uint64_t kCfAllocDefValAddr = kExtraDataBase + 0x10;  // void* = 0
    const uint64_t kCfAllocNullValAddr = kExtraDataBase + 0x20; // void* = 0
    sha256_di_addr = kExtraDataBase + 0x100;

    // Forward _malloc_type_malloc(size, type_id) -> jump directly to SapShims _malloc!
    extra.add("_malloc_type_malloc", [&extra](const emu::HookContext& ctx) {
        uint64_t sz = ctx.reg_read(emu::REG_X0);
        std::cerr << "[dbg] malloc_type_malloc(sz=" << sz << ") LR=0x" << std::hex
                  << ctx.reg_read(emu::REG_X30) << std::dec << "\n";
        ctx.reg_write(emu::REG_PC, extra.malloc_addr);
    });
    extra.add("___memcpy_chk", [](const emu::HookContext& ctx) {
        uint64_t dst = ctx.reg_read(emu::REG_X0);
        uint64_t src = ctx.reg_read(emu::REG_X0 + 1);
        uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
        if (len > 0) {
            Bytes tmp = ctx.mem_read(src, size_t(len));
            ctx.mem_write(dst, tmp);
        }
        ctx.reg_write(emu::REG_X0, dst);
    });
    extra.add("___memset_chk", [](const emu::HookContext& ctx) {
        uint64_t dst = ctx.reg_read(emu::REG_X0);
        uint8_t val = uint8_t(ctx.reg_read(emu::REG_X0 + 1) & 0xff);
        uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
        if (len > 0) {
            Bytes tmp(size_t(len), val);
            ctx.mem_write(dst, tmp);
        }
        ctx.reg_write(emu::REG_X0, dst);
    });
    extra.add("___strcpy_chk", [](const emu::HookContext& ctx) {
        uint64_t dst = ctx.reg_read(emu::REG_X0);
        uint64_t src = ctx.reg_read(emu::REG_X0 + 1);
        std::string s = NacExtraShims::read_cstr(ctx, src);
        Bytes b(s.begin(), s.end());
        b.push_back(0);
        ctx.mem_write(dst, b);
        ctx.reg_write(emu::REG_X0, dst);
    });
    extra.add("_strlen", [](const emu::HookContext& ctx) {
        std::string s = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
        ctx.reg_write(emu::REG_X0, s.size());
    });
    extra.add("__platform_strnlen", [](const emu::HookContext& ctx) {
        uint64_t ptr = ctx.reg_read(emu::REG_X0);
        uint64_t maxlen = ctx.reg_read(emu::REG_X0 + 1);
        std::string s = NacExtraShims::read_cstr(ctx, ptr, size_t(std::min<uint64_t>(maxlen, 65536)));
        ctx.reg_write(emu::REG_X0, std::min<uint64_t>(s.size(), maxlen));
    });
    extra.add("_time", [](const emu::HookContext& ctx) {
        uint64_t out = ctx.reg_read(emu::REG_X0);
        uint64_t now = uint64_t(std::time(nullptr));
        if (out != 0) {
            uint8_t b[8];
            store_le64(b, now);
            ctx.mem_write(out, BytesView(b, 8));
        }
        ctx.reg_write(emu::REG_X0, now);
    });
    extra.add("_arc4random_uniform", [](const emu::HookContext& ctx) {
        uint32_t upper = uint32_t(ctx.reg_read(emu::REG_X0));
        uint32_t val = upper ? arc4random_uniform(upper) : 0;
        ctx.reg_write(emu::REG_X0, val);
    });
    extra.add("_getpid", [](const emu::HookContext& ctx) {
        std::cerr << "[shim] getpid() -> 1234\n";
        ctx.reg_write(emu::REG_X0, 1234);
    });
    extra.add("_proc_pidpath", [](const emu::HookContext& ctx) {
        int pid = int(ctx.reg_read(emu::REG_X0));
        uint64_t buf = ctx.reg_read(emu::REG_X0 + 1);
        uint32_t bufsz = uint32_t(ctx.reg_read(emu::REG_X0 + 2));
        const std::string path = "/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount";
        std::cerr << "[shim] proc_pidpath(pid=" << pid << ", bufsz=" << bufsz << ")\n";
        if (buf != 0 && bufsz > path.size()) {
            Bytes b(path.begin(), path.end());
            b.push_back(0);
            ctx.mem_write(buf, b);
            ctx.reg_write(emu::REG_X0, path.size());
        } else {
            ctx.reg_write(emu::REG_X0, 0);
        }
    });
    extra.add("_sysctlbyname", [use_real_host](const emu::HookContext& ctx) {
        std::string name = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
        uint64_t oldp = ctx.reg_read(emu::REG_X0 + 1);
        uint64_t oldlenp = ctx.reg_read(emu::REG_X0 + 2);
        uint64_t avail = oldlenp ? le64(ctx.mem_read(oldlenp, 8).data()) : 0;
        if (use_real_host && oldlenp != 0) {
            size_t len = size_t(avail);
            Bytes buf(oldp ? len : 0);
            int r = ::sysctlbyname(name.c_str(), oldp ? buf.data() : nullptr, &len, nullptr, 0);
            if (r == 0) {
                if (oldp != 0 && len > 0) ctx.mem_write(oldp, BytesView(buf.data(), len));
                uint8_t lbuf[8];
                store_le64(lbuf, len);
                ctx.mem_write(oldlenp, BytesView(lbuf, 8));
                ctx.reg_write(emu::REG_X0, 0);
                return;
            }
            ctx.reg_write(emu::REG_X0, UINT64_MAX);
            return;
        }
        std::cerr << "[shim] sysctlbyname(\"" << name << "\", oldp=0x" << std::hex << oldp
                  << ", avail=" << std::dec << avail << ")\n";
        auto write_bytes = [&](BytesView b) -> bool {
            if (oldlenp == 0) return false;
            if (oldp != 0) {
                if (avail < b.size()) return false;
                ctx.mem_write(oldp, b);
            }
            uint8_t lbuf[8];
            store_le64(lbuf, b.size());
            ctx.mem_write(oldlenp, BytesView(lbuf, 8));
            return true;
        };
        if (name == "kern.osrevision") {
            uint8_t v[4];
            store_le32(v, 199506u);
            ctx.reg_write(emu::REG_X0, write_bytes(BytesView(v, 4)) ? 0 : UINT64_MAX);
            return;
        }
        if (name == "kern.hv_vmm_present") {
            uint8_t v[4] = {};
            ctx.reg_write(emu::REG_X0, write_bytes(BytesView(v, 4)) ? 0 : UINT64_MAX);
            return;
        }
        std::string answer;
        if (name == "kern.osversion") answer = "26A434";
        else if (name == "hw.model") answer = "Mac14,2";
        else if (name == "hw.machine") answer = "arm64";
        else if (name == "hw.targettype") answer = "J413";
        else if (name == "kern.osrelease") answer = "27.0.0";
        else if (name == "kern.osproductversion") answer = "27.0.1";
        else if (name == "kern.ostype") answer = "Darwin";
        if (!answer.empty()) {
            Bytes b(answer.begin(), answer.end());
            b.push_back(0);
            ctx.reg_write(emu::REG_X0, write_bytes(b) ? 0 : UINT64_MAX);
            return;
        }
        if (oldlenp != 0) {
            uint8_t zero[8] = {};
            ctx.mem_write(oldlenp, BytesView(zero, 8));
        }
        ctx.reg_write(emu::REG_X0, UINT64_MAX);
    });
    extra.add("___snprintf_chk", [](const emu::HookContext& ctx) {
        uint64_t dst = ctx.reg_read(emu::REG_X0);
        uint64_t maxlen = ctx.reg_read(emu::REG_X0 + 1);
        std::string fmt = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 4));
        std::string result;
        if (fmt == "%s") {
            uint64_t sp = ctx.reg_read(emu::REG_SP);
            uint64_t arg0 = le64(ctx.mem_read(sp, 8).data());
            result = NacExtraShims::read_cstr(ctx, arg0);
        }
        std::cerr << "[dbg] snprintf_chk maxlen=" << maxlen << " fmt=\"" << fmt << "\" res_len=" << result.size() << "\n";
        if (dst != 0 && maxlen > 0) {
            size_t n = std::min<size_t>(result.size(), size_t(maxlen - 1));
            Bytes b(result.begin(), result.begin() + std::ptrdiff_t(n));
            b.push_back(0);
            ctx.mem_write(dst, b);
        }
        ctx.reg_write(emu::REG_X0, result.size());
    });
    extra.add("_sscanf", [](const emu::HookContext& ctx) {
        std::string str = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
        std::string fmt = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
        uint64_t sp = ctx.reg_read(emu::REG_SP);
        if (fmt == "%2x" || fmt == "%02x" || fmt == "%x") {
            uint64_t out_ptr = le64(ctx.mem_read(sp, 8).data());
            unsigned int val = 0;
            int n = std::sscanf(str.c_str(), fmt.c_str(), &val);
            std::cerr << "[dbg] sscanf strlen=" << str.size() << " fmt=\"" << fmt << "\" out=0x"
                      << std::hex << out_ptr << std::dec << " n=" << n << "\n";
            if (n == 1 && out_ptr != 0) {
                uint8_t b[4];
                store_le32(b, val);
                ctx.mem_write(out_ptr, BytesView(b, 4));
            }
            ctx.reg_write(emu::REG_X0, uint64_t(n));
            return;
        }
        std::cerr << "[shim] sscanf(len=" << str.size() << ", \"" << fmt << "\") [UNHANDLED]\n";
        ctx.reg_write(emu::REG_X0, 0);
    });
    extra.add("_IOMasterPort", [](const emu::HookContext& ctx) {
        uint64_t out = ctx.reg_read(emu::REG_X0 + 1);
        std::cerr << "[shim] IOMasterPort()\n";
        if (out != 0) {
            uint8_t z[4] = {};
            ctx.mem_write(out, BytesView(z, 4));
        }
        ctx.reg_write(emu::REG_X0, 0);
    });
    extra.add("_IOServiceMatching", [&](const emu::HookContext& ctx) {
        std::string name = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
        uint32_t h = next_io_id++;
        io_objs[h] = name;
        std::cerr << "[shim] IOServiceMatching(\"" << name << "\") -> 0x" << std::hex << h << std::dec << "\n";
        ctx.reg_write(emu::REG_X0, h);
    });
    extra.add("_IOServiceGetMatchingServices", [&](const emu::HookContext& ctx) {
        uint32_t matching = uint32_t(ctx.reg_read(emu::REG_X0 + 1));
        uint64_t iter_out = ctx.reg_read(emu::REG_X0 + 2);
        std::string svc = io_objs.count(matching) ? io_objs[matching] : "?";
        std::cerr << "[shim] IOServiceGetMatchingServices(\"" << svc << "\")\n";
        if (iter_out != 0) {
            uint8_t b[4];
            store_le32(b, 0x2001);
            ctx.mem_write(iter_out, BytesView(b, 4));
        }
        ctx.reg_write(emu::REG_X0, 0);
    });
    extra.add("_IOIteratorNext", [](const emu::HookContext& ctx) {
        uint32_t iter = uint32_t(ctx.reg_read(emu::REG_X0));
        std::cerr << "[shim] IOIteratorNext(iter=0x" << std::hex << iter << std::dec << ") -> 0\n";
        ctx.reg_write(emu::REG_X0, 0);
    });
    extra.add("_IORegistryEntryFromPath", [&](const emu::HookContext& ctx) {
        std::string path = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
        uint32_t h = next_io_id++;
        io_objs[h] = path;
        std::cerr << "[shim] IORegistryEntryFromPath(\"" << path << "\") -> 0x" << std::hex << h << std::dec << "\n";
        ctx.reg_write(emu::REG_X0, h);
    });
    extra.add("_IORegistryEntryCreateCFProperty", [&](const emu::HookContext& ctx) {
        uint32_t entry = uint32_t(ctx.reg_read(emu::REG_X0));
        uint64_t key_cf = ctx.reg_read(emu::REG_X0 + 1);
        std::string ename = io_objs.count(entry) ? io_objs[entry] : "?";
        std::string kname = "?";
        if (auto it = cf_objs.find(key_cf); it != cf_objs.end()) {
            kname.assign(it->second.data.begin(), it->second.data.end());
        }
        std::cerr << "[shim] IORegistryEntryCreateCFProperty(\"" << ename << "\", \"" << kname << "\")\n";
        if (use_real_host && real_io_from_path && real_io_prop && real_cf_str) {
            uint32_t rent = real_io_from_path(0, ename.c_str());
            if (rent) {
                void* ks = real_cf_str(nullptr, kname.c_str(), 0x08000100u);
                void* rv = real_io_prop(rent, ks, nullptr, 0);
                real_cf_rel(ks);
                real_io_rel(rent);
                if (rv) {
                    unsigned long tid = real_cf_tid(rv);
                    uint64_t h = 0;
                    if (tid == real_cf_data_tid()) {
                        long n = real_cf_data_len(rv);
                        const uint8_t* p = real_cf_data_ptr(rv);
                        if (n >= 0 && p) h = make_cf_data(Bytes(p, p + n));
                    } else if (tid == real_cf_str_tid()) {
                        char tmp[256] = {};
                        if (real_cf_str_cstr(rv, tmp, sizeof(tmp), 0x08000100u)) h = make_cf_string(tmp);
                    }
                    real_cf_rel(rv);
                    ctx.reg_write(emu::REG_X0, h);
                    return;
                }
            }
            ctx.reg_write(emu::REG_X0, 0);
            return;
        }
        if (kname == "IOPlatformUUID") {
            ctx.reg_write(emu::REG_X0, make_cf_string("A1B2C3D4-E5F6-4789-ABCD-EF0123456789"));
        } else if (kname == "IOPlatformSerialNumber" || kname == "serial-number") {
            ctx.reg_write(emu::REG_X0, make_cf_string("C02ZJ123MD"));
        } else if (kname == "boot-uuid") {
            std::string u = "B2C3D4E5-F6A7-4890-BCDE-F0123456789A";
            Bytes b(u.begin(), u.end());
            b.push_back(0);
            ctx.reg_write(emu::REG_X0, make_cf_data(std::move(b)));
        } else if (kname == "mac-address-wifi0") {
            ctx.reg_write(emu::REG_X0, make_cf_data({0x02, 0x11, 0x22, 0x33, 0x44, 0x55}));
        } else if (kname == "Gq3489ugfi" || kname == "Fyp98tpgj" || kname == "kbjfrfpoJU" ||
                   kname == "oycqAZloTNDm" || kname == "abKPld1EcMni") {
            // Omit IOPower:/ encrypted keys (NULL -> NAC bitmask 0x03) so server does not verify kext-bound blobs
            ctx.reg_write(emu::REG_X0, 0);
        } else if (kname == "mlb-serial-number") {
            std::string mlb = "C0212340000123456";
            Bytes b(mlb.begin(), mlb.end());
            b.push_back(0);
            ctx.reg_write(emu::REG_X0, make_cf_data(std::move(b)));
        } else if (kname == "unique-chip-id") {
            // Matches UniqueDeviceID "00008112-0011223344556677" (LE 64-bit ECID 0x0011223344556677)
            ctx.reg_write(emu::REG_X0, make_cf_data({0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00}));
        } else if (kname == "chip-id") {
            ctx.reg_write(emu::REG_X0, make_cf_data({0x12, 0x81, 0x00, 0x00}));
        } else if (kname == "board-id") {
            ctx.reg_write(emu::REG_X0, make_cf_data({0x04, 0x00, 0x00, 0x00}));
        } else {
            ctx.reg_write(emu::REG_X0, 0);
        }
    });
    extra.add("_IOServiceOpen", [](const emu::HookContext& ctx) {
        uint32_t svc = uint32_t(ctx.reg_read(emu::REG_X0));
        uint32_t type = uint32_t(ctx.reg_read(emu::REG_X0 + 2));
        std::cerr << "[shim] IOServiceOpen(svc=0x" << std::hex << svc << ", type=" << std::dec << type << ")\n";
        ctx.reg_write(emu::REG_X0, 0xe00002c2ULL);
    });
    extra.add("_IOConnectCallStructMethod", [](const emu::HookContext& ctx) {
        uint32_t conn = uint32_t(ctx.reg_read(emu::REG_X0));
        uint32_t sel = uint32_t(ctx.reg_read(emu::REG_X0 + 1));
        std::cerr << "[shim] IOConnectCallStructMethod(conn=0x" << std::hex << conn
                  << ", sel=" << std::dec << sel << ")\n";
        ctx.reg_write(emu::REG_X0, 0xe00002c2ULL);
    });
    extra.add("_IOObjectRelease", [](const emu::HookContext& ctx) {
        ctx.reg_write(emu::REG_X0, 0);
    });

    // CoreFoundation string / data shims
    extra.add("_CFStringCreateWithCString", [&](const emu::HookContext& ctx) {
        std::string s = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
        ctx.reg_write(emu::REG_X0, make_cf_string(s));
    });
    extra.add("_CFStringCreateWithCStringNoCopy", [&](const emu::HookContext& ctx) {
        std::string s = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
        ctx.reg_write(emu::REG_X0, make_cf_string(s));
    });
    extra.add("_CFGetTypeID", [&](const emu::HookContext& ctx) {
        uint64_t h = ctx.reg_read(emu::REG_X0);
        auto it = cf_objs.find(h);
        ctx.reg_write(emu::REG_X0, it != cf_objs.end() ? it->second.type_id : 0);
    });
    extra.add("_CFStringGetTypeID", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 7); });
    extra.add("_CFDataGetTypeID", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 19); });
    extra.add("_CFStringGetLength", [&](const emu::HookContext& ctx) {
        auto it = cf_objs.find(ctx.reg_read(emu::REG_X0));
        ctx.reg_write(emu::REG_X0, it != cf_objs.end() ? it->second.data.size() : 0);
    });
    extra.add("_CFStringGetMaximumSizeForEncoding", [](const emu::HookContext& ctx) {
        uint64_t len = ctx.reg_read(emu::REG_X0);
        uint32_t enc = uint32_t(ctx.reg_read(emu::REG_X0 + 1));
        // CoreFoundation: single-byte encodings (MacRoman=0, ASCII=0x600, ISOLatin1=0x201) -> len * 1; UTF-8 -> len * 3.
        uint64_t mult = (enc == 0 || enc == 0x0600 || enc == 0x0201) ? 1 : 3;
        ctx.reg_write(emu::REG_X0, len * mult);
    });
    extra.add("_CFStringGetCString", [&](const emu::HookContext& ctx) {
        uint64_t h = ctx.reg_read(emu::REG_X0);
        uint64_t dst = ctx.reg_read(emu::REG_X0 + 1);
        uint64_t bufsz = ctx.reg_read(emu::REG_X0 + 2);
        auto it = cf_objs.find(h);
        if (it == cf_objs.end() || dst == 0 || bufsz <= it->second.data.size()) {
            ctx.reg_write(emu::REG_X0, 0);
            return;
        }
        Bytes b = it->second.data;
        b.push_back(0);
        ctx.mem_write(dst, b);
        ctx.reg_write(emu::REG_X0, 1);
    });
    extra.add("_CFDataGetLength", [&](const emu::HookContext& ctx) {
        auto it = cf_objs.find(ctx.reg_read(emu::REG_X0));
        ctx.reg_write(emu::REG_X0, it != cf_objs.end() ? it->second.data.size() : 0);
    });
    extra.add("_CFDataGetBytes", [&](const emu::HookContext& ctx) {
        uint64_t h = ctx.reg_read(emu::REG_X0);
        uint64_t loc = ctx.reg_read(emu::REG_X0 + 1);
        uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
        uint64_t dst = ctx.reg_read(emu::REG_X0 + 3);
        auto it = cf_objs.find(h);
        if (it != cf_objs.end() && dst != 0 && loc + len <= it->second.data.size() && len > 0) {
            ctx.mem_write(dst, BytesView(it->second.data.data() + loc, size_t(len)));
        }
    });
    extra.add("_CFRelease", [&](const emu::HookContext& ctx) {
        cf_objs.erase(ctx.reg_read(emu::REG_X0));
    });

    // corecrypto SHA-256 shims (ccsha256_di / ccdigest_init / ccdigest_update / ccdigest_final)
    uint64_t ccsha256_final_shim = extra.add("_ccsha256_final", [&](const emu::HookContext& ctx) {
        uint64_t c = ctx.reg_read(emu::REG_X0 + 1);
        uint64_t out = ctx.reg_read(emu::REG_X0 + 2);
        auto digest = sha256_ctxs[c].finish();
        ctx.mem_write(out, BytesView(digest.data(), digest.size()));
        sha256_ctxs.erase(c);
    });
    // Populate fake ccdigest_info at sha256_di_addr:
    // +0: output_size=32, +8: state_size=32, +16: block_size=64, +24: oid_size=11,
    // +48: compress, +56: final
    {
        uint8_t di[96] = {};
        store_le64(di + 0, 32);
        store_le64(di + 8, 32);
        store_le64(di + 16, 64);
        store_le64(di + 24, 11);
        store_le64(di + 56, ccsha256_final_shim);
        machine.engine().mem_write(sha256_di_addr, BytesView(di, sizeof(di)));
    }
    extra.add("_ccsha256_di", [sha256_di_addr](const emu::HookContext& ctx) {
        std::cerr << "[shim] ccsha256_di()\n";
        ctx.reg_write(emu::REG_X0, sha256_di_addr);
    });
    extra.add("_ccdigest_init", [&](const emu::HookContext& ctx) {
        uint64_t c = ctx.reg_read(emu::REG_X0 + 1);
        sha256_ctxs[c] = crypto::Sha256();
    });
    extra.add("_ccdigest_update", [&](const emu::HookContext& ctx) {
        uint64_t c = ctx.reg_read(emu::REG_X0 + 1);
        uint64_t len = ctx.reg_read(emu::REG_X0 + 2);
        uint64_t data = ctx.reg_read(emu::REG_X0 + 3);
        std::cerr << "[dbg] ccdigest_update(ctx=0x" << std::hex << c << std::dec << ", len=" << len << ")\n";
        if (len > 0) {
            Bytes b = ctx.mem_read(data, size_t(len));
            sha256_ctxs[c].update(b);
        }
    });
    extra.add("_MGCopyAnswer", [&](const emu::HookContext& ctx) {
        uint64_t key_cf = ctx.reg_read(emu::REG_X0);
        std::string kname = "?";
        if (auto it = cf_objs.find(key_cf); it != cf_objs.end()) {
            kname.assign(it->second.data.begin(), it->second.data.end());
        } else if (key_cf != 0) {
            // Could be a static __cfstring in AppleAccount! Read CFString struct: isa(0), flags(8), str_ptr(16), len(24)
            try {
                uint64_t sp = le64(ctx.mem_read(key_cf + 16, 8).data());
                kname = NacExtraShims::read_cstr(ctx, sp);
            } catch (...) {
            }
        }
        std::cerr << "[shim] MGCopyAnswer(\"" << kname << "\")\n";
        if (use_real_host && real_mg_copy && real_cf_str) {
            void* ks = real_cf_str(nullptr, kname.c_str(), 0x08000100u);
            void* rv = real_mg_copy(ks);
            real_cf_rel(ks);
            uint64_t h = 0;
            if (rv) {
                if (real_cf_tid(rv) == real_cf_str_tid()) {
                    char tmp[256] = {};
                    if (real_cf_str_cstr(rv, tmp, sizeof(tmp), 0x08000100u)) h = make_cf_string(tmp);
                }
                real_cf_rel(rv);
            }
            ctx.reg_write(emu::REG_X0, h);
            return;
        }
        if (kname == "UniqueDeviceID") {
            ctx.reg_write(emu::REG_X0, make_cf_string("00008112-0011223344556677"));
        } else if (kname == "HardwareUUID") {
            ctx.reg_write(emu::REG_X0, make_cf_string("A1B2C3D4-E5F6-4789-ABCD-EF0123456789"));
        } else if (kname == "SerialNumber") {
            ctx.reg_write(emu::REG_X0, make_cf_string("C02ZJ123MD"));
        } else {
            ctx.reg_write(emu::REG_X0, 0);
        }
    });
    extra.install(machine.engine());

    sap::SymbolResolver resolve = [&](const std::string& name) -> uint64_t {
        if (auto it = extra.by_name.find(name); it != extra.by_name.end()) return it->second;
        return shims.resolve(name);
    };
    sap::EngineMemory memory(machine.engine());

    // Combine iOSStore's 23 prelinked functions + AppleAccount's 13 extra functions + 0x1a010xxxx stub islands
    std::vector<std::pair<uint64_t, std::string>> all_funcs;
    for (const auto& [addr, name] : sap::prelinked::kFunctions) all_funcs.emplace_back(addr, name);
    const std::pair<uint64_t, const char*> aa_funcs[] = {
        {0x18069373c, "_malloc_type_malloc"},
        {0x18071a0a4, "___snprintf_chk"},
        {0x18071aca0, "___memcpy_chk"},
        {0x180721b44, "_time"},
        {0x180723148, "___strcpy_chk"},
        {0x1807257e8, "_sscanf"},
        {0x180727cd4, "_arc4random_uniform"},
        {0x180849164, "_getpid"},
        {0x18084a8fc, "_proc_pidpath"},
        {0x180894aa0, "__platform_strnlen"},
        {0x184d6cb74, "_IOServiceOpen"},
        {0x184d6ddb0, "_IOConnectCallStructMethod"},
        {0x184d91264, "_IOMasterPort"},
        // Direct stub islands called via BL from AppleAccount NAC code
        {0x1a0103810, "_CFGetTypeID"},
        {0x1a0103900, "_CFRelease"},
        {0x1a0103bf0, "_MGCopyAnswer"},
        {0x1a0104940, "___stack_chk_fail"},
        {0x1a0104e60, "_dispatch_once"},
        {0x1a0105380, "_malloc_type_malloc"},
        {0x1a0106540, "_free"},
        {0x1a0108050, "_CFDataGetBytes"},
        {0x1a0108060, "_CFDataGetLength"},
        {0x1a0108070, "_CFDataGetTypeID"},
        {0x1a010b480, "_CFStringGetTypeID"},
        {0x1a010b810, "_IOObjectRelease"},
        {0x1a010b850, "_IORegistryEntryCreateCFProperty"},
        {0x1a010b860, "_IORegistryEntryFromPath"},
        {0x1a010bed0, "_CFStringGetCString"},
        {0x1a010bee0, "_CFStringGetLength"},
        {0x1a010bef0, "_CFStringGetMaximumSizeForEncoding"},
        {0x1a010c070, "_ccdigest_init"},
        {0x1a010c080, "_ccdigest_update"},
        {0x1a010c170, "_ccsha256_di"},
        {0x1a0115f00, "_CFStringCreateWithCStringNoCopy"},
    };
    for (const auto& [addr, name] : aa_funcs) all_funcs.emplace_back(addr, name);

    const std::pair<uint64_t, uint64_t> extra_slots[] = {
        {0x1e01b0bf0, kCfAllocDefValAddr},
        {0x1e01b0c10, kCfAllocNullValAddr},
        {0x1e01bee30, kIoMainPortValAddr},
    };

    // Map pages & install trampolines + slots (same mechanism as sap_prelinked.cpp)
    {
        std::set<uint64_t> pages;
        for (const auto& [addr, _] : all_funcs) {
            pages.insert(addr & ~0xfffULL);
            pages.insert((addr + 15) & ~0xfffULL);
        }
        for (const auto& [addr, _] : sap::prelinked::kSlots) pages.insert(addr & ~0xfffULL);
        for (const auto& [addr, _] : extra_slots) pages.insert(addr & ~0xfffULL);
        for (uint64_t p : pages) memory.map(p, 4096);
        for (const auto& [addr, name] : all_funcs) {
            uint64_t tgt = resolve(name);
            uint8_t tramp[16];
            store_le32(tramp, 0x5800'0050u);      // ldr x16, #8
            store_le32(tramp + 4, 0xd61f'0200u);  // br x16
            store_le64(tramp + 8, tgt);
            memory.write(addr, BytesView(tramp, 16));
        }
        for (const auto& [addr, name] : sap::prelinked::kSlots) {
            uint64_t val = resolve(name);
            uint8_t b[8];
            store_le64(b, val);
            memory.write(addr, BytesView(b, 8));
        }
        for (const auto& [addr, val] : extra_slots) {
            uint8_t b[8];
            store_le64(b, val);
            memory.write(addr, BytesView(b, 8));
        }
    }

    image.prepare_prelinked(all_funcs, resolve);
    image.load(memory);

    // Log calls to SapShims (0x200000000000..0x200000010000) except malloc/free
    {
        uint64_t a_malloc = shims.resolve("_malloc");
        uint64_t a_free = shims.resolve("_free");
        machine.engine().add_code_hook(sap::kShimBase, sap::kShimBase + sap::kShimCodeSize - 1,
            [a_malloc, a_free](const emu::HookContext& ctx, uint64_t addr, uint32_t) {
                if (addr == a_malloc || addr == a_free) return;
                std::cerr << "[sap-shim] slot=0x" << std::hex << (addr - sap::kShimBase)
                          << " LR=0x" << ctx.reg_read(emu::REG_X30) << std::dec << "\n";
            });
    }

    // Check if NAC code data-reads its own __text section (anti-tamper / self-check)!
    size_t text_reads = 0;
    size_t text_reads_rewritten = 0;
    uint64_t text_read_min = UINT64_MAX, text_read_max = 0;
    machine.engine().add_memory_read_hook([&](const emu::HookContext&, uint64_t addr, uint32_t size) {
        if (addr >= 0x19f5986f8ULL && addr < 0x19f81c86cULL) {
            ++text_reads;
            if (addr < text_read_min) text_read_min = addr;
            if (addr + size > text_read_max) text_read_max = addr + size;
            uint64_t off = (addr - 0x19f596000ULL) & ~3ULL;
            if (off + 4 <= aa_bytes.size()) {
                uint32_t orig = le32(aa_bytes.data() + off);
                if (sap::without_pointer_authentication(orig) != orig) ++text_reads_rewritten;
            }
        }
    });

    // Log any unmapped memory access before Unicorn aborts
    machine.engine().add_memory_fault_hook([](const emu::HookContext& ctx, uint64_t addr, uint32_t size) {
        uint64_t pc = ctx.reg_read(emu::REG_PC);
        uint64_t lr = ctx.reg_read(emu::REG_X30);
        uint64_t sp = ctx.reg_read(emu::REG_SP);
        std::cerr << "UNMAPPED ACCESS: addr=0x" << std::hex << addr << " size=" << std::dec << size
                  << " PC=0x" << std::hex << pc << " LR=0x" << lr << " SP=0x" << sp << "\n";
        for (int r = 0; r < 29; ++r) {
            std::cerr << " X" << std::dec << r << "=0x" << std::hex << ctx.reg_read(emu::REG_X0 + r);
            if ((r + 1) % 6 == 0) std::cerr << "\n";
        }
        std::cerr << std::dec << "\n";
        return false;
    });

    // 3. Call NACInit
    machine.begin_call();
    uint64_t g_cert = machine.scratch(cert, cert.size());
    uint64_t g_ctx = machine.scratch({}, 8);
    uint64_t g_req = machine.scratch({}, 8);
    uint64_t g_req_len = machine.scratch({}, 4);
    std::cout << "Invoking NACInit (_KxmB0CKvgWt)...\n";
    uint64_t rc = 0;
    try {
        rc = machine.invoke(fn_init, {g_cert, uint64_t(cert.size()), g_ctx, g_req, g_req_len});
    } catch (const std::exception& e) {
        if (auto fault = shims.take_fault()) std::cerr << "SHIM FAULT: " << *fault << "\n";
        std::cerr << "NACInit threw: " << e.what() << "\n";
        return 1;
    }
    if (auto fault = shims.take_fault()) {
        std::cerr << "SHIM FAULT: " << *fault << "\n";
        return 1;
    }
    int32_t status = int32_t(rc);
    uint64_t ctx_val = sap::read_u64(machine, g_ctx);
    uint64_t req_ptr = sap::read_u64(machine, g_req);
    uint32_t req_len = sap::read_u32(machine, g_req_len);
    std::cout << "NACInit returned rc=" << status << " ctx=0x" << std::hex << ctx_val
              << " req_ptr=0x" << req_ptr << std::dec << " req_len=" << req_len << "\n";
    if (status != 0 || ctx_val == 0 || req_ptr == 0 || req_len == 0) return 1;

    Bytes req_bytes = machine.engine().mem_read(req_ptr, req_len);
    std::cout << "Unicorn req[0..32]:";
    for (size_t i = 0; i < std::min<size_t>(req_bytes.size(), 32); ++i)
        std::cout << " " << std::hex << std::setw(2) << std::setfill('0') << int(req_bytes[i]);
    std::cout << std::dec << "\n";
    machine.invoke(fn_free, {req_ptr});

    // 4. GET /setup/qualify/session (matching AAAbsintheSigner)
    std::string req_b64 = b64_encode(req_bytes);
    http::Request sreq;
    sreq.method = "GET";
    sreq.url = "https://setup.icloud.com/setup/qualify/session";
    sreq.headers.set("X-MMe-Nas-Session", req_b64);
    auto sresp = http::send(sreq, 1 << 20);
    std::cout << "GET qualify/session -> HTTP " << sresp.status << " bytes=" << sresp.body.size() << "\n";
    if (sresp.status != 200 || sresp.body.empty()) return 1;

    // Unwrap XML plist <key>session-info</key><data>...</data> OR raw base64 OR JSON!
    Bytes session_info = sresp.body;
    std::string body_str(reinterpret_cast<const char*>(sresp.body.data()), sresp.body.size());
    std::cout << "  body prefix: " << body_str.substr(0, std::min<size_t>(body_str.size(), 80)) << "\n";
    if (auto p = body_str.find("<data>"); p != std::string::npos) {
        auto q = body_str.find("</data>", p + 6);
        if (q != std::string::npos) {
            session_info = b64_decode(std::string_view(body_str).substr(p + 6, q - (p + 6)));
            std::cout << "  unwrapped plist <data>: " << session_info.size() << " bytes\n";
        }
    } else if (auto p = body_str.find("\"session-info\""); p != std::string::npos) {
        auto c = body_str.find(':', p);
        auto q1 = body_str.find('"', c + 1);
        auto q2 = body_str.find('"', q1 + 1);
        if (q1 != std::string::npos && q2 != std::string::npos) {
            session_info = b64_decode(std::string_view(body_str).substr(q1 + 1, q2 - q1 - 1));
            std::cout << "  unwrapped json session-info: " << session_info.size() << " bytes\n";
        }
    } else if (!body_str.empty() && body_str[0] != 0x00 && std::isalnum(static_cast<unsigned char>(body_str[0]))) {
        Bytes dec = b64_decode(body_str);
        if (dec.size() > 100) {
            session_info = std::move(dec);
            std::cout << "  base64-decoded session_info: " << session_info.size() << " bytes\n";
        }
    }

    // 5. Call NACKeyEstablishment
    machine.begin_call();
    uint64_t g_sess = machine.scratch(session_info, session_info.size());
    rc = machine.invoke(fn_keyest, {ctx_val, g_sess, uint64_t(session_info.size())});
    std::cout << "NACKeyEstablishment returned rc=" << int32_t(rc) << "\n";
    if (int32_t(rc) != 0) return 1;

    // 6. Call NACSign on 16-byte test payload
    machine.begin_call();
    const char payload[] = "0123456789abcdef";
    uint64_t g_in = machine.scratch(BytesView(reinterpret_cast<const uint8_t*>(payload), 16), 16);
    uint64_t g_sig = machine.scratch({}, 8);
    uint64_t g_sig_len = machine.scratch({}, 4);
    rc = machine.invoke(fn_sign, {ctx_val, g_in, 16ULL, g_sig, g_sig_len});
    uint64_t sig_ptr = sap::read_u64(machine, g_sig);
    uint32_t sig_len = sap::read_u32(machine, g_sig_len);
    std::cout << "NACSign returned rc=" << int32_t(rc) << " sig_len=" << sig_len << "\n";
    if (int32_t(rc) != 0 || sig_ptr == 0 || sig_len == 0) return 1;

    Bytes sig = machine.engine().mem_read(sig_ptr, sig_len);
    machine.invoke(fn_free, {sig_ptr});
    machine.invoke(fn_dispose, {ctx_val});

    std::cout << "Signature first 64 bytes:\n ";
    for (size_t i = 0; i < std::min<size_t>(sig.size(), 64); ++i) {
        std::cout << " " << std::hex << std::setw(2) << std::setfill('0') << int(sig[i]);
        if ((i + 1) % 16 == 0) std::cout << "\n ";
    }
    if (sig.size() >= 0x24e) {
        std::cout << "\nSignature [0x22e..0x24e]:\n ";
        for (size_t i = 0x22e; i < 0x24e; ++i)
            std::cout << " " << std::hex << std::setw(2) << std::setfill('0') << int(sig[i]);
    }
    std::cout << std::dec << "\n";
    std::cout << "Self __text data reads: total=" << text_reads
              << " hitting_rewritten_pac=" << text_reads_rewritten
              << " range=0x" << std::hex << text_read_min << "..0x" << text_read_max << std::dec << "\n";
    return 0;
}

int cmd_serve(int port, bool use_real_host) {
    ipa::host::ensure_curl_client();

    using fn_IORegFromPath = uint32_t (*)(uint32_t, const char*);
    using fn_IORegCreateProp = void* (*)(uint32_t, void*, void*, uint32_t);
    using fn_IOObjRel = int (*)(uint32_t);
    using fn_CFStrCreate = void* (*)(void*, const char*, uint32_t);
    using fn_CFGetTID = unsigned long (*)(void*);
    using fn_CFTypeID = unsigned long (*)();
    using fn_CFDataLen = long (*)(void*);
    using fn_CFDataPtr = const uint8_t* (*)(void*);
    using fn_CFStrGetCStr = bool (*)(void*, char*, long, uint32_t);
    using fn_CFRel = void (*)(void*);
    using fn_MGCopy = void* (*)(void*);

    void* h_io = use_real_host ? dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY) : nullptr;
    void* h_cf = use_real_host ? dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY) : nullptr;
    void* h_mg = use_real_host ? dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY) : nullptr;
    auto real_io_from_path = h_io ? reinterpret_cast<fn_IORegFromPath>(dlsym(h_io, "IORegistryEntryFromPath")) : nullptr;
    auto real_io_prop = h_io ? reinterpret_cast<fn_IORegCreateProp>(dlsym(h_io, "IORegistryEntryCreateCFProperty")) : nullptr;
    auto real_io_rel = h_io ? reinterpret_cast<fn_IOObjRel>(dlsym(h_io, "IOObjectRelease")) : nullptr;
    auto real_cf_str = h_cf ? reinterpret_cast<fn_CFStrCreate>(dlsym(h_cf, "CFStringCreateWithCString")) : nullptr;
    auto real_cf_tid = h_cf ? reinterpret_cast<fn_CFGetTID>(dlsym(h_cf, "CFGetTypeID")) : nullptr;
    auto real_cf_data_tid = h_cf ? reinterpret_cast<fn_CFTypeID>(dlsym(h_cf, "CFDataGetTypeID")) : nullptr;
    auto real_cf_str_tid = h_cf ? reinterpret_cast<fn_CFTypeID>(dlsym(h_cf, "CFStringGetTypeID")) : nullptr;
    auto real_cf_data_len = h_cf ? reinterpret_cast<fn_CFDataLen>(dlsym(h_cf, "CFDataGetLength")) : nullptr;
    auto real_cf_data_ptr = h_cf ? reinterpret_cast<fn_CFDataPtr>(dlsym(h_cf, "CFDataGetBytePtr")) : nullptr;
    auto real_cf_str_cstr = h_cf ? reinterpret_cast<fn_CFStrGetCStr>(dlsym(h_cf, "CFStringGetCString")) : nullptr;
    auto real_cf_rel = h_cf ? reinterpret_cast<fn_CFRel>(dlsym(h_cf, "CFRelease")) : nullptr;
    auto real_mg_copy = h_mg ? reinterpret_cast<fn_MGCopy>(dlsym(h_mg, "MGCopyAnswer")) : nullptr;

    // Load AppleAccount + set up Unicorn ARM64 once, establish a live NAC session, and serve POST /absinthe-sign
    Bytes aa_bytes = read_file_bytes(kCacheFile);
    sap::Image image = sap::Image::open("AppleAccount", aa_bytes);
    uint64_t fn_init = image.export_address("_KxmB0CKvgWt", image.base());
    uint64_t fn_keyest = image.export_address("_nDYmeMqvWb", image.base());
    uint64_t fn_sign = image.export_address("_t1BoNctgaUu66", image.base());
    uint64_t fn_dispose = image.export_address("_IW1PcFszqNK", image.base());
    uint64_t fn_free = image.export_address("_Be81a395Bf0", image.base());

    sap::GuestMachine machine;
    sap::SapShims shims;
    shims.install(machine.engine());

    NacExtraShims extra;
    extra.base_shims = &shims;
    extra.malloc_addr = shims.resolve("_malloc");

    struct CfObj { uint64_t type_id; Bytes data; };
    std::map<uint64_t, CfObj> cf_objs;
    uint64_t next_cf_id = 0x70000001ULL;
    auto make_cf_string = [&](const std::string& s) -> uint64_t {
        uint64_t h = next_cf_id++;
        cf_objs[h] = {7, Bytes(s.begin(), s.end())};
        return h;
    };
    auto make_cf_data = [&](Bytes b) -> uint64_t {
        uint64_t h = next_cf_id++;
        cf_objs[h] = {19, std::move(b)};
        return h;
    };
    std::map<uint32_t, std::string> io_objs;
    uint32_t next_io_id = 0x3001;
    std::map<uint64_t, crypto::Sha256> sha256_ctxs;

    constexpr uint64_t kExtraDataBase = 0x0000'2101'0000'0000ULL;
    machine.engine().mem_map(kExtraDataBase, 4096);
    { Bytes z(4096, 0); machine.engine().mem_write(kExtraDataBase, z); }
    const uint64_t kIoMainPortValAddr = kExtraDataBase + 0x00;
    const uint64_t kCfAllocDefValAddr = kExtraDataBase + 0x10;
    const uint64_t kCfAllocNullValAddr = kExtraDataBase + 0x20;
    const uint64_t sha256_di_addr = kExtraDataBase + 0x100;

    extra.add("_malloc_type_malloc", [&extra](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_PC, extra.malloc_addr); });
    extra.add("___memcpy_chk", [](const emu::HookContext& ctx) {
        uint64_t dst = ctx.reg_read(emu::REG_X0), src = ctx.reg_read(emu::REG_X0 + 1), len = ctx.reg_read(emu::REG_X0 + 2);
        if (len > 0) ctx.mem_write(dst, ctx.mem_read(src, size_t(len)));
        ctx.reg_write(emu::REG_X0, dst);
    });
    extra.add("___memset_chk", [](const emu::HookContext& ctx) {
        uint64_t dst = ctx.reg_read(emu::REG_X0), len = ctx.reg_read(emu::REG_X0 + 2);
        uint8_t val = uint8_t(ctx.reg_read(emu::REG_X0 + 1) & 0xff);
        if (len > 0) { Bytes tmp(size_t(len), val); ctx.mem_write(dst, tmp); }
        ctx.reg_write(emu::REG_X0, dst);
    });
    extra.add("___strcpy_chk", [](const emu::HookContext& ctx) {
        uint64_t dst = ctx.reg_read(emu::REG_X0);
        std::string s = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
        Bytes b(s.begin(), s.end()); b.push_back(0); ctx.mem_write(dst, b);
        ctx.reg_write(emu::REG_X0, dst);
    });
    extra.add("_strlen", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0)).size()); });
    extra.add("__platform_strnlen", [](const emu::HookContext& ctx) {
        uint64_t maxlen = ctx.reg_read(emu::REG_X0 + 1);
        std::string s = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0), size_t(std::min<uint64_t>(maxlen, 65536)));
        ctx.reg_write(emu::REG_X0, std::min<uint64_t>(s.size(), maxlen));
    });
    extra.add("_time", [](const emu::HookContext& ctx) {
        uint64_t out = ctx.reg_read(emu::REG_X0), now = uint64_t(std::time(nullptr));
        if (out != 0) { uint8_t b[8]; store_le64(b, now); ctx.mem_write(out, BytesView(b, 8)); }
        ctx.reg_write(emu::REG_X0, now);
    });
    extra.add("_arc4random_uniform", [](const emu::HookContext& ctx) {
        uint32_t u = uint32_t(ctx.reg_read(emu::REG_X0));
        ctx.reg_write(emu::REG_X0, u ? arc4random_uniform(u) : 0);
    });
    extra.add("_getpid", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 1234); });
    extra.add("_proc_pidpath", [](const emu::HookContext& ctx) {
        uint64_t buf = ctx.reg_read(emu::REG_X0 + 1);
        uint32_t bufsz = uint32_t(ctx.reg_read(emu::REG_X0 + 2));
        const std::string p = "/System/Library/PrivateFrameworks/AppleAccount.framework/Versions/A/AppleAccount";
        if (buf != 0 && bufsz > p.size()) {
            Bytes b(p.begin(), p.end()); b.push_back(0); ctx.mem_write(buf, b);
            ctx.reg_write(emu::REG_X0, p.size());
        } else ctx.reg_write(emu::REG_X0, 0);
    });
    extra.add("_sysctlbyname", [use_real_host](const emu::HookContext& ctx) {
        std::string name = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
        uint64_t oldp = ctx.reg_read(emu::REG_X0 + 1), oldlenp = ctx.reg_read(emu::REG_X0 + 2);
        uint64_t avail = oldlenp ? le64(ctx.mem_read(oldlenp, 8).data()) : 0;
        if (use_real_host && oldlenp != 0) {
            size_t len = size_t(avail);
            Bytes buf(oldp ? len : 0);
            if (::sysctlbyname(name.c_str(), oldp ? buf.data() : nullptr, &len, nullptr, 0) == 0) {
                if (oldp != 0 && len > 0) ctx.mem_write(oldp, BytesView(buf.data(), len));
                uint8_t lbuf[8]; store_le64(lbuf, len); ctx.mem_write(oldlenp, BytesView(lbuf, 8));
                ctx.reg_write(emu::REG_X0, 0);
                return;
            }
            ctx.reg_write(emu::REG_X0, UINT64_MAX);
            return;
        }
        auto write_bytes = [&](BytesView b) -> bool {
            if (oldlenp == 0) return false;
            if (oldp != 0) { if (avail < b.size()) return false; ctx.mem_write(oldp, b); }
            uint8_t lbuf[8]; store_le64(lbuf, b.size()); ctx.mem_write(oldlenp, BytesView(lbuf, 8));
            return true;
        };
        if (name == "kern.osrevision") { uint8_t v[4]; store_le32(v, 199506u); ctx.reg_write(emu::REG_X0, write_bytes(BytesView(v, 4)) ? 0 : UINT64_MAX); return; }
        if (name == "kern.hv_vmm_present") { uint8_t v[4] = {}; ctx.reg_write(emu::REG_X0, write_bytes(BytesView(v, 4)) ? 0 : UINT64_MAX); return; }
        std::string answer;
        if (name == "kern.osversion") answer = "26A434";
        else if (name == "hw.model") answer = "Mac14,2";
        else if (name == "hw.machine") answer = "arm64";
        else if (name == "hw.targettype") answer = "J413";
        else if (name == "kern.osrelease") answer = "27.0.0";
        else if (name == "kern.osproductversion") answer = "27.0.1";
        else if (name == "kern.ostype") answer = "Darwin";
        if (!answer.empty()) {
            Bytes b(answer.begin(), answer.end()); b.push_back(0);
            ctx.reg_write(emu::REG_X0, write_bytes(b) ? 0 : UINT64_MAX);
            return;
        }
        ctx.reg_write(emu::REG_X0, UINT64_MAX);
    });
    extra.add("___snprintf_chk", [](const emu::HookContext& ctx) {
        uint64_t dst = ctx.reg_read(emu::REG_X0), maxlen = ctx.reg_read(emu::REG_X0 + 1);
        std::string fmt = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 4));
        std::string result;
        if (fmt == "%s") {
            uint64_t arg0 = le64(ctx.mem_read(ctx.reg_read(emu::REG_SP), 8).data());
            result = NacExtraShims::read_cstr(ctx, arg0);
        }
        if (dst != 0 && maxlen > 0) {
            size_t n = std::min<size_t>(result.size(), size_t(maxlen - 1));
            Bytes b(result.begin(), result.begin() + std::ptrdiff_t(n)); b.push_back(0);
            ctx.mem_write(dst, b);
        }
        ctx.reg_write(emu::REG_X0, result.size());
    });
    extra.add("_sscanf", [](const emu::HookContext& ctx) {
        std::string str = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
        std::string fmt = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
        if (fmt == "%2x" || fmt == "%02x" || fmt == "%x") {
            uint64_t out_ptr = le64(ctx.mem_read(ctx.reg_read(emu::REG_SP), 8).data());
            unsigned int val = 0;
            int n = std::sscanf(str.c_str(), fmt.c_str(), &val);
            if (n == 1 && out_ptr != 0) { uint8_t b[4]; store_le32(b, val); ctx.mem_write(out_ptr, BytesView(b, 4)); }
            ctx.reg_write(emu::REG_X0, uint64_t(n));
            return;
        }
        ctx.reg_write(emu::REG_X0, 0);
    });
    extra.add("_IOMasterPort", [](const emu::HookContext& ctx) {
        uint64_t out = ctx.reg_read(emu::REG_X0 + 1);
        if (out != 0) { uint8_t z[4] = {}; ctx.mem_write(out, BytesView(z, 4)); }
        ctx.reg_write(emu::REG_X0, 0);
    });
    extra.add("_IOServiceMatching", [&](const emu::HookContext& ctx) {
        uint32_t h = next_io_id++; io_objs[h] = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0));
        ctx.reg_write(emu::REG_X0, h);
    });
    extra.add("_IOServiceGetMatchingServices", [](const emu::HookContext& ctx) {
        uint64_t out = ctx.reg_read(emu::REG_X0 + 2);
        if (out != 0) { uint8_t b[4]; store_le32(b, 0x2001); ctx.mem_write(out, BytesView(b, 4)); }
        ctx.reg_write(emu::REG_X0, 0);
    });
    extra.add("_IOIteratorNext", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0); });
    extra.add("_IORegistryEntryFromPath", [&](const emu::HookContext& ctx) {
        uint32_t h = next_io_id++; io_objs[h] = NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1));
        ctx.reg_write(emu::REG_X0, h);
    });
    extra.add("_IORegistryEntryCreateCFProperty", [&](const emu::HookContext& ctx) {
        uint32_t entry = uint32_t(ctx.reg_read(emu::REG_X0));
        uint64_t key_cf = ctx.reg_read(emu::REG_X0 + 1);
        std::string ename = io_objs.count(entry) ? io_objs[entry] : "?";
        std::string kname;
        if (auto it = cf_objs.find(key_cf); it != cf_objs.end()) kname.assign(it->second.data.begin(), it->second.data.end());
        if (use_real_host && real_io_from_path && real_io_prop && real_cf_str) {
            uint32_t rent = real_io_from_path(0, ename.c_str());
            uint64_t h = 0;
            if (rent) {
                void* ks = real_cf_str(nullptr, kname.c_str(), 0x08000100u);
                void* rv = real_io_prop(rent, ks, nullptr, 0);
                real_cf_rel(ks); real_io_rel(rent);
                if (rv) {
                    unsigned long tid = real_cf_tid(rv);
                    if (tid == real_cf_data_tid()) {
                        long n = real_cf_data_len(rv); const uint8_t* p = real_cf_data_ptr(rv);
                        if (n >= 0 && p) h = make_cf_data(Bytes(p, p + n));
                    } else if (tid == real_cf_str_tid()) {
                        char tmp[256] = {};
                        if (real_cf_str_cstr(rv, tmp, sizeof(tmp), 0x08000100u)) h = make_cf_string(tmp);
                    }
                    real_cf_rel(rv);
                }
            }
            ctx.reg_write(emu::REG_X0, h);
            return;
        }
        if (kname == "IOPlatformUUID") ctx.reg_write(emu::REG_X0, make_cf_string("A1B2C3D4-E5F6-4789-ABCD-EF0123456789"));
        else if (kname == "IOPlatformSerialNumber" || kname == "serial-number") ctx.reg_write(emu::REG_X0, make_cf_string("C02ZJ123MD"));
        else if (kname == "boot-uuid") { std::string u = "B2C3D4E5-F6A7-4890-BCDE-F0123456789A"; Bytes b(u.begin(), u.end()); b.push_back(0); ctx.reg_write(emu::REG_X0, make_cf_data(std::move(b))); }
        else if (kname == "mac-address-wifi0") ctx.reg_write(emu::REG_X0, make_cf_data({0x02,0x11,0x22,0x33,0x44,0x55}));
        else if (kname == "Gq3489ugfi" || kname == "Fyp98tpgj" || kname == "kbjfrfpoJU" ||
                 kname == "oycqAZloTNDm" || kname == "abKPld1EcMni") ctx.reg_write(emu::REG_X0, 0);
        else if (kname == "mlb-serial-number") { std::string mlb = "C0212340000123456"; Bytes b(mlb.begin(), mlb.end()); b.push_back(0); ctx.reg_write(emu::REG_X0, make_cf_data(std::move(b))); }
        else if (kname == "unique-chip-id") ctx.reg_write(emu::REG_X0, make_cf_data({0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00}));
        else if (kname == "board-id") ctx.reg_write(emu::REG_X0, make_cf_data({0x04,0x00,0x00,0x00}));
        else ctx.reg_write(emu::REG_X0, 0);
    });
    extra.add("_IOServiceOpen", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0xe00002c2ULL); });
    extra.add("_IOConnectCallStructMethod", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0xe00002c2ULL); });
    extra.add("_IOObjectRelease", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 0); });
    extra.add("_CFStringCreateWithCString", [&](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, make_cf_string(NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1)))); });
    extra.add("_CFStringCreateWithCStringNoCopy", [&](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, make_cf_string(NacExtraShims::read_cstr(ctx, ctx.reg_read(emu::REG_X0 + 1)))); });
    extra.add("_CFGetTypeID", [&](const emu::HookContext& ctx) { auto it = cf_objs.find(ctx.reg_read(emu::REG_X0)); ctx.reg_write(emu::REG_X0, it != cf_objs.end() ? it->second.type_id : 0); });
    extra.add("_CFStringGetTypeID", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 7); });
    extra.add("_CFDataGetTypeID", [](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, 19); });
    extra.add("_CFStringGetLength", [&](const emu::HookContext& ctx) { auto it = cf_objs.find(ctx.reg_read(emu::REG_X0)); ctx.reg_write(emu::REG_X0, it != cf_objs.end() ? it->second.data.size() : 0); });
    extra.add("_CFStringGetMaximumSizeForEncoding", [](const emu::HookContext& ctx) {
        uint64_t len = ctx.reg_read(emu::REG_X0);
        uint32_t enc = uint32_t(ctx.reg_read(emu::REG_X0 + 1));
        uint64_t mult = (enc == 0 || enc == 0x0600 || enc == 0x0201) ? 1 : 3;
        ctx.reg_write(emu::REG_X0, len * mult);
    });
    extra.add("_CFStringGetCString", [&](const emu::HookContext& ctx) {
        auto it = cf_objs.find(ctx.reg_read(emu::REG_X0));
        uint64_t dst = ctx.reg_read(emu::REG_X0 + 1), bufsz = ctx.reg_read(emu::REG_X0 + 2);
        if (it == cf_objs.end() || dst == 0 || bufsz <= it->second.data.size()) { ctx.reg_write(emu::REG_X0, 0); return; }
        Bytes b = it->second.data; b.push_back(0); ctx.mem_write(dst, b); ctx.reg_write(emu::REG_X0, 1);
    });
    extra.add("_CFDataGetLength", [&](const emu::HookContext& ctx) { auto it = cf_objs.find(ctx.reg_read(emu::REG_X0)); ctx.reg_write(emu::REG_X0, it != cf_objs.end() ? it->second.data.size() : 0); });
    extra.add("_CFDataGetBytes", [&](const emu::HookContext& ctx) {
        auto it = cf_objs.find(ctx.reg_read(emu::REG_X0));
        uint64_t loc = ctx.reg_read(emu::REG_X0 + 1), len = ctx.reg_read(emu::REG_X0 + 2), dst = ctx.reg_read(emu::REG_X0 + 3);
        if (it != cf_objs.end() && dst != 0 && loc + len <= it->second.data.size() && len > 0)
            ctx.mem_write(dst, BytesView(it->second.data.data() + loc, size_t(len)));
    });
    extra.add("_CFRelease", [&](const emu::HookContext& ctx) { cf_objs.erase(ctx.reg_read(emu::REG_X0)); });
    uint64_t ccsha256_final_shim = extra.add("_ccsha256_final", [&](const emu::HookContext& ctx) {
        uint64_t c = ctx.reg_read(emu::REG_X0 + 1), out = ctx.reg_read(emu::REG_X0 + 2);
        auto digest = sha256_ctxs[c].finish();
        ctx.mem_write(out, BytesView(digest.data(), digest.size()));
        sha256_ctxs.erase(c);
    });
    { uint8_t di[96] = {}; store_le64(di, 32); store_le64(di+8, 32); store_le64(di+16, 64); store_le64(di+24, 11); store_le64(di+56, ccsha256_final_shim); machine.engine().mem_write(sha256_di_addr, BytesView(di, sizeof(di))); }
    extra.add("_ccsha256_di", [sha256_di_addr](const emu::HookContext& ctx) { ctx.reg_write(emu::REG_X0, sha256_di_addr); });
    extra.add("_ccdigest_init", [&](const emu::HookContext& ctx) { sha256_ctxs[ctx.reg_read(emu::REG_X0 + 1)] = crypto::Sha256(); });
    extra.add("_ccdigest_update", [&](const emu::HookContext& ctx) {
        uint64_t c = ctx.reg_read(emu::REG_X0 + 1), len = ctx.reg_read(emu::REG_X0 + 2), data = ctx.reg_read(emu::REG_X0 + 3);
        if (len > 0) sha256_ctxs[c].update(ctx.mem_read(data, size_t(len)));
    });
    extra.add("_MGCopyAnswer", [&](const emu::HookContext& ctx) {
        uint64_t key_cf = ctx.reg_read(emu::REG_X0);
        std::string kname;
        if (auto it = cf_objs.find(key_cf); it != cf_objs.end()) kname.assign(it->second.data.begin(), it->second.data.end());
        else if (key_cf != 0) { try { kname = NacExtraShims::read_cstr(ctx, le64(ctx.mem_read(key_cf + 16, 8).data())); } catch (...) {} }
        if (use_real_host && real_mg_copy && real_cf_str) {
            void* ks = real_cf_str(nullptr, kname.c_str(), 0x08000100u);
            void* rv = real_mg_copy(ks);
            real_cf_rel(ks);
            uint64_t h = 0;
            if (rv) {
                if (real_cf_tid(rv) == real_cf_str_tid()) {
                    char tmp[256] = {};
                    if (real_cf_str_cstr(rv, tmp, sizeof(tmp), 0x08000100u)) h = make_cf_string(tmp);
                }
                real_cf_rel(rv);
            }
            ctx.reg_write(emu::REG_X0, h);
            return;
        }
        if (kname == "UniqueDeviceID") ctx.reg_write(emu::REG_X0, make_cf_string("00008112-0011223344556677"));
        else ctx.reg_write(emu::REG_X0, 0);
    });
    // Install quietly (no trace spam)
    machine.engine().mem_map(NacExtraShims::kBase, NacExtraShims::kSize);
    { Bytes code(NacExtraShims::kSize, 0); for (size_t off = 0; off < code.size(); off += NacExtraShims::kSlotSize) store_le32(code.data() + off, 0xd65f'03c0u); machine.engine().mem_write(NacExtraShims::kBase, code); }
    machine.engine().add_code_hook(NacExtraShims::kBase, NacExtraShims::kBase + NacExtraShims::kSize - 1,
        [&extra](const emu::HookContext& ctx, uint64_t addr, uint32_t) {
            uint64_t idx = (addr - NacExtraShims::kBase) / NacExtraShims::kSlotSize;
            extra.slots[idx].second(ctx);
        });

    sap::SymbolResolver resolve = [&](const std::string& name) -> uint64_t {
        if (auto it = extra.by_name.find(name); it != extra.by_name.end()) return it->second;
        return shims.resolve(name);
    };
    sap::EngineMemory memory(machine.engine());
    std::vector<std::pair<uint64_t, std::string>> all_funcs;
    for (const auto& [addr, name] : sap::prelinked::kFunctions) all_funcs.emplace_back(addr, name);
    const std::pair<uint64_t, const char*> aa_funcs[] = {
        {0x18069373c, "_malloc_type_malloc"}, {0x18071a0a4, "___snprintf_chk"}, {0x18071aca0, "___memcpy_chk"},
        {0x180721b44, "_time"}, {0x180723148, "___strcpy_chk"}, {0x1807257e8, "_sscanf"},
        {0x180727cd4, "_arc4random_uniform"}, {0x180849164, "_getpid"}, {0x18084a8fc, "_proc_pidpath"},
        {0x180894aa0, "__platform_strnlen"}, {0x184d6cb74, "_IOServiceOpen"}, {0x184d6ddb0, "_IOConnectCallStructMethod"},
        {0x184d91264, "_IOMasterPort"}, {0x1a0103810, "_CFGetTypeID"}, {0x1a0103900, "_CFRelease"},
        {0x1a0103bf0, "_MGCopyAnswer"}, {0x1a0104940, "___stack_chk_fail"}, {0x1a0104e60, "_dispatch_once"},
        {0x1a0105380, "_malloc_type_malloc"}, {0x1a0106540, "_free"}, {0x1a0108050, "_CFDataGetBytes"},
        {0x1a0108060, "_CFDataGetLength"}, {0x1a0108070, "_CFDataGetTypeID"}, {0x1a010b480, "_CFStringGetTypeID"},
        {0x1a010b810, "_IOObjectRelease"}, {0x1a010b850, "_IORegistryEntryCreateCFProperty"},
        {0x1a010b860, "_IORegistryEntryFromPath"}, {0x1a010bed0, "_CFStringGetCString"},
        {0x1a010bee0, "_CFStringGetLength"}, {0x1a010bef0, "_CFStringGetMaximumSizeForEncoding"},
        {0x1a010c070, "_ccdigest_init"}, {0x1a010c080, "_ccdigest_update"}, {0x1a010c170, "_ccsha256_di"},
        {0x1a0115f00, "_CFStringCreateWithCStringNoCopy"},
    };
    for (const auto& [addr, name] : aa_funcs) all_funcs.emplace_back(addr, name);
    const std::pair<uint64_t, uint64_t> extra_slots[] = {
        {0x1e01b0bf0, kCfAllocDefValAddr}, {0x1e01b0c10, kCfAllocNullValAddr}, {0x1e01bee30, kIoMainPortValAddr},
    };
    {
        std::set<uint64_t> pages;
        for (const auto& [addr, _] : all_funcs) { pages.insert(addr & ~0xfffULL); pages.insert((addr + 15) & ~0xfffULL); }
        for (const auto& [addr, _] : sap::prelinked::kSlots) pages.insert(addr & ~0xfffULL);
        for (const auto& [addr, _] : extra_slots) pages.insert(addr & ~0xfffULL);
        for (uint64_t p : pages) memory.map(p, 4096);
        for (const auto& [addr, name] : all_funcs) {
            uint8_t tramp[16]; store_le32(tramp, 0x5800'0050u); store_le32(tramp + 4, 0xd61f'0200u); store_le64(tramp + 8, resolve(name));
            memory.write(addr, BytesView(tramp, 16));
        }
        for (const auto& [addr, name] : sap::prelinked::kSlots) { uint8_t b[8]; store_le64(b, resolve(name)); memory.write(addr, BytesView(b, 8)); }
        for (const auto& [addr, val] : extra_slots) { uint8_t b[8]; store_le64(b, val); memory.write(addr, BytesView(b, 8)); }
    }
    image.prepare_prelinked(all_funcs, resolve);
    image.load(memory);

    uint64_t nac_ctx = 0;
    auto ensure_ctx = [&]() {
        if (nac_ctx != 0) return;
        auto cert_resp = http::send(http::Request::get("https://setup.icloud.com/setup/qualify/cert?ver=P3.13.0"), 1 << 20);
        if (cert_resp.status != 200 || cert_resp.body.empty()) bail("cert fetch failed");
        machine.begin_call();
        uint64_t g_cert = machine.scratch(cert_resp.body, cert_resp.body.size());
        uint64_t g_ctx = machine.scratch({}, 8), g_req = machine.scratch({}, 8), g_req_len = machine.scratch({}, 4);
        int32_t rc = int32_t(machine.invoke(fn_init, {g_cert, uint64_t(cert_resp.body.size()), g_ctx, g_req, g_req_len}));
        if (rc != 0) bail("NACInit rc=" + std::to_string(rc));
        uint64_t c = sap::read_u64(machine, g_ctx), rp = sap::read_u64(machine, g_req);
        uint32_t rl = sap::read_u32(machine, g_req_len);
        Bytes req_b = machine.engine().mem_read(rp, rl);
        machine.invoke(fn_free, {rp});

        http::Request sreq; sreq.method = "GET"; sreq.url = "https://setup.icloud.com/setup/qualify/session";
        sreq.headers.set("X-MMe-Nas-Session", b64_encode(req_b));
        auto sresp = http::send(sreq, 1 << 20);
        if (sresp.status != 200) bail("qualify/session HTTP " + std::to_string(sresp.status));
        std::string bs(reinterpret_cast<const char*>(sresp.body.data()), sresp.body.size());
        Bytes sinfo;
        if (auto p = bs.find("\"session-info\""); p != std::string::npos) {
            auto q1 = bs.find('"', bs.find(':', p) + 1);
            auto q2 = bs.find('"', q1 + 1);
            sinfo = b64_decode(std::string_view(bs).substr(q1 + 1, q2 - q1 - 1));
        }
        machine.begin_call();
        uint64_t g_s = machine.scratch(sinfo, sinfo.size());
        rc = int32_t(machine.invoke(fn_keyest, {c, g_s, uint64_t(sinfo.size())}));
        if (rc != 0) { machine.invoke(fn_dispose, {c}); bail("NACKeyEst rc=" + std::to_string(rc)); }
        nac_ctx = c;
        std::cout << "[serve] NAC session established (ctx=0x" << std::hex << nac_ctx << std::dec << ")\n" << std::flush;
    };
    ensure_ctx();

    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(uint16_t(port));
    if (bind(sfd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0 || listen(sfd, 16) != 0) bail("bind/listen failed");
    std::cout << "[serve] Listening on 127.0.0.1:" << port << " (Unicorn ARM64 AppleAccount 26A434)\n" << std::flush;

    for (;;) {
        int cfd = accept(sfd, nullptr, nullptr);
        if (cfd < 0) continue;
        std::string req;
        char buf[4096];
        size_t hdr_end = std::string::npos, content_len = 0;
        for (;;) {
            ssize_t n = read(cfd, buf, sizeof(buf));
            if (n <= 0) break;
            req.append(buf, size_t(n));
            if (hdr_end == std::string::npos) {
                hdr_end = req.find("\r\n\r\n");
                if (hdr_end != std::string::npos) {
                    std::string low = req.substr(0, hdr_end);
                    for (char& c : low) c = char(std::tolower(static_cast<unsigned char>(c)));
                    if (auto p = low.find("content-length:"); p != std::string::npos)
                        content_len = std::strtoull(low.c_str() + p + 15, nullptr, 10);
                }
            }
            if (hdr_end != std::string::npos && req.size() >= hdr_end + 4 + content_len) break;
        }
        std::string body = (hdr_end != std::string::npos) ? req.substr(hdr_end + 4, content_len) : "";
        std::string resp;
        if (req.rfind("GET /health", 0) == 0) {
            resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 29\r\n\r\n{\"ok\":true,\"engine\":\"arm64\"}";
        } else {
            try {
                ensure_ctx();
                machine.begin_call();
                uint64_t g_in = body.empty() ? 0 : machine.scratch(BytesView(reinterpret_cast<const uint8_t*>(body.data()), body.size()), body.size());
                uint64_t g_sig = machine.scratch({}, 8), g_len = machine.scratch({}, 4);
                int32_t rc = int32_t(machine.invoke(fn_sign, {nac_ctx, g_in, uint64_t(body.size()), g_sig, g_len}));
                uint64_t sp = sap::read_u64(machine, g_sig);
                uint32_t sl = sap::read_u32(machine, g_len);
                if (rc != 0 || sp == 0 || sl == 0) bail("NACSign rc=" + std::to_string(rc));
                Bytes sig = machine.engine().mem_read(sp, sl);
                machine.invoke(fn_free, {sp});
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
                       std::to_string(sig.size()) + "\r\nConnection: close\r\n\r\n";
                resp.append(reinterpret_cast<const char*>(sig.data()), sig.size());
                std::cout << "[serve] signed body=" << body.size() << " B -> sig=" << sig.size() << " B\n" << std::flush;
            } catch (const std::exception& e) {
                std::cerr << "[serve] sign error: " << e.what() << "\n";
                resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
            }
        }
        (void)write(cfd, resp.data(), resp.size());
        close(cfd);
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc < 2) {
            std::cerr << "usage: nac_arm64_proto extract | inspect [root_hex...] | resolve <hex...> | run\n";
            return 2;
        }
        std::string cmd = argv[1];
        if (cmd == "extract") return cmd_extract();
        if (cmd == "inspect") {
            std::vector<uint64_t> roots;
            for (int i = 2; i < argc; ++i) roots.push_back(std::strtoull(argv[i], nullptr, 0));
            return cmd_inspect(roots);
        }
        if (cmd == "resolve") {
            std::vector<uint64_t> addrs;
            for (int i = 2; i < argc; ++i) addrs.push_back(std::strtoull(argv[i], nullptr, 0));
            return cmd_resolve(addrs);
        }
        if (cmd == "run") return cmd_run(argc >= 3 && std::string(argv[2]) == "--real-host");
        if (cmd == "serve") {
            int port = argc >= 3 ? std::atoi(argv[2]) : 19837;
            bool rh = argc >= 4 && std::string(argv[3]) == "--real-host";
            return cmd_serve(port, rh);
        }
        std::cerr << "unknown command: " << cmd << "\n";
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
}
