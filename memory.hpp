#pragma once
#include <windows.h>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace memory {

    struct module_info {
        uintptr_t   base = 0;
        size_t      size = 0;
        std::string path;
        uint32_t    timestamp = 0;
    };

    struct pattern {
        std::vector<uint8_t> bytes;
        std::vector<uint8_t> mask; // 1 = exact, 0 = wildcard
    };

    bool read(HANDLE h, uintptr_t addr, void* buf, size_t size);

    template <typename T>
    bool read(HANDLE h, uintptr_t addr, T& out) {
        return read(h, addr, &out, sizeof(T));
    }

    bool get_main_module(HANDLE h, module_info& out);
    bool get_section_range(HANDLE h, uintptr_t base, const char* name, uintptr_t& start, size_t& size);
    bool compile_pattern(const char* sig, pattern& out);
    std::vector<uintptr_t> scan(HANDLE h, uintptr_t start, size_t size, const pattern& p, size_t max_hits);
    bool resolve_rip(HANDLE h, uintptr_t instr, int disp_off, int instr_len, uintptr_t& out);
    bool deref(HANDLE h, uintptr_t addr, uintptr_t& out);
    bool is_readable(HANDLE h, uintptr_t addr, size_t size);
    bool in_module(uintptr_t addr, const module_info& m);
    std::string protection_name(DWORD protect);

}
