#include "memory.hpp"
#include <psapi.h>
#include <cstring>
#include <cstdio>

#pragma comment(lib, "psapi.lib")

namespace memory {

    bool read(HANDLE h, uintptr_t addr, void* buf, size_t size) {
        if (!addr || !size) return false;
        SIZE_T got = 0;
        if (!ReadProcessMemory(h, reinterpret_cast<LPCVOID>(addr), buf, size, &got)) return false;
        return got == size;
    }

    bool get_main_module(HANDLE h, module_info& out) {
        HMODULE mods[1024];
        DWORD needed = 0;
        if (!EnumProcessModulesEx(h, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) return false;
        if (needed < sizeof(HMODULE) || !mods[0]) return false;

        MODULEINFO mi{};
        if (!GetModuleInformation(h, mods[0], &mi, sizeof(mi))) return false;

        out.base = reinterpret_cast<uintptr_t>(mi.lpBaseOfDll);
        out.size = mi.SizeOfImage;
        if (!out.base || !out.size) return false;

        char path[MAX_PATH]{};
        if (GetModuleFileNameExA(h, mods[0], path, MAX_PATH)) out.path = path;

        IMAGE_DOS_HEADER dos{};
        IMAGE_NT_HEADERS64 nt{};
        if (read(h, out.base, dos) && dos.e_magic == IMAGE_DOS_SIGNATURE &&
            read(h, out.base + dos.e_lfanew, nt) && nt.Signature == IMAGE_NT_SIGNATURE) {
            out.timestamp = nt.FileHeader.TimeDateStamp;
        }
        return true;
    }

    bool get_section_range(HANDLE h, uintptr_t base, const char* name, uintptr_t& start, size_t& size) {
        IMAGE_DOS_HEADER dos{};
        if (!read(h, base, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;

        IMAGE_NT_HEADERS64 nt{};
        if (!read(h, base + dos.e_lfanew, nt) || nt.Signature != IMAGE_NT_SIGNATURE) return false;

        IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(&nt);
        for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i, ++sec) {
            char nm[9]{};
            memcpy(nm, sec->Name, 8);
            if (_stricmp(nm, name) != 0) continue;

            size_t vsize = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
            if (!vsize) return false;
            start = base + sec->VirtualAddress;
            size = vsize;
            return true;
        }
        return false;
    }

    bool compile_pattern(const char* sig, pattern& out) {
        out.bytes.clear();
        out.mask.clear();
        if (!sig) return false;

        std::string tok;
        for (const char* c = sig;; ++c) {
            if (*c == ' ' || *c == '\0') {
                if (!tok.empty()) {
                    if (tok == "?" || tok == "??") {
                        out.bytes.push_back(0);
                        out.mask.push_back(0);
                    }
                    else {
                        out.bytes.push_back(static_cast<uint8_t>(strtoul(tok.c_str(), nullptr, 16)));
                        out.mask.push_back(1);
                    }
                    tok.clear();
                }
                if (*c == '\0') break;
            }
            else {
                tok.push_back(*c);
            }
        }
        return !out.bytes.empty();
    }

    bool is_readable(HANDLE h, uintptr_t addr, size_t size) {
        if (!addr) return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) return false;
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        const DWORD p = mbi.Protect & 0xFF;
        if (p != PAGE_READONLY && p != PAGE_READWRITE && p != PAGE_WRITECOPY &&
            p != PAGE_EXECUTE_READ && p != PAGE_EXECUTE_READWRITE && p != PAGE_EXECUTE_WRITECOPY)
            return false;
        if (size) {
            uintptr_t end = addr + size;
            uintptr_t region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (end > region_end) return is_readable(h, region_end, end - region_end);
        }
        return true;
    }

    bool in_module(uintptr_t addr, const module_info& m) {
        return addr >= m.base && addr < m.base + m.size;
    }

    bool resolve_rip(HANDLE h, uintptr_t instr, int disp_off, int instr_len, uintptr_t& out) {
        int32_t disp = 0;
        if (!read(h, instr + disp_off, disp)) return false;
        out = instr + instr_len + static_cast<intptr_t>(disp);
        return true;
    }

    bool deref(HANDLE h, uintptr_t addr, uintptr_t& out) {
        uint64_t v = 0;
        if (!read(h, addr, v)) return false;
        out = static_cast<uintptr_t>(v);
        return out != 0;
    }

    std::vector<uintptr_t> scan(HANDLE h, uintptr_t start, size_t size, const pattern& p, size_t max_hits) {
        std::vector<uintptr_t> hits;
        const size_t plen = p.bytes.size();
        if (!plen || !size || !start) return hits;

        constexpr size_t chunk = 1u << 20;
        std::vector<uint8_t> buf(chunk + plen);

        for (size_t off = 0; off < size && hits.size() < max_hits; off += chunk) {
            size_t want = chunk + plen - 1;
            if (off + want > size) want = size - off;
            if (want < plen) break;

            if (!is_readable(h, start + off, want)) continue;
            if (!read(h, start + off, buf.data(), want)) continue;

            const size_t limit = want - plen + 1;
            const bool wild_first = p.mask[0] == 0;

            for (size_t i = 0; i < limit; ++i) {
                if (!wild_first) {
                    const void* f = memchr(buf.data() + i, p.bytes[0], limit - i);
                    if (!f) break;
                    i = static_cast<size_t>(static_cast<const uint8_t*>(f) - buf.data());
                }
                bool ok = true;
                for (size_t k = 1; k < plen; ++k) {
                    if (p.mask[k] && buf[i + k] != p.bytes[k]) { ok = false; break; }
                }
                if (ok) {
                    hits.push_back(start + off + i);
                    if (hits.size() >= max_hits) break;
                }
            }
        }
        return hits;
    }

    std::string protection_name(DWORD protect) {
        switch (protect & 0xFF) {
        case PAGE_NOACCESS:          return "NOACCESS";
        case PAGE_READONLY:          return "R";
        case PAGE_READWRITE:         return "RW";
        case PAGE_EXECUTE:           return "X";
        case PAGE_EXECUTE_READ:      return "RX";
        case PAGE_EXECUTE_READWRITE: return "RWX";
        default:                     return "?";
        }
    }

}
