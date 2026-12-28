#include <windows.h>
#include <winver.h>
#include <psapi.h>
#include <iostream>
#include <thread>
#include <chrono>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <ctime>
#include <cstring>
#include <cstdint>
#include <algorithm>

#include "process/process.hpp"
#include "memory/memory.hpp"
#include "utils/utils.hpp"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "version.lib")

enum class mode { rip_deref, rip_addr, direct };

struct offset_def {
    const char* name;
    const char* sig;
    mode        m;
    int         disp_off;
    int         instr_len;
    int         depth;
    const char* section;
    bool        experimental;
};

// disp_off/instr_len = 3/7 because every usable signature anchors on a RIP-relative disp32.
static const offset_def g_offsets[] = {
    { "world",                   "48 8B 05 ? ? ? ? 33 D2 48 8B 40 08 8A CA 48 85 C0 74 16 48 8B", mode::rip_deref, 3, 7, 1, ".text", false },
    { "replay_interface",        "48 8D 0D ? ? ? ? 48 ? ? E8 ? ? ? ? 48 8D 0D ? ? ? ? 8A D8 E8 ? ? ? ? 84 DB 75 13 48 8D 0D ? ? ? ? 48 8B D7 E8 ? ? ? ? 84 C0 74 BC 8B 8F", mode::rip_addr, 3, 7, 0, ".text", false },
    { "viewport",                "48 8B 15 ? ? ? ? 48 8D 2D ? ? ? ? 48 8B CD", mode::rip_deref, 3, 7, 1, ".text", false },
    { "blip_list",               "4C 8D 05 ? ? ? ? 0F B7 C1", mode::rip_addr, 3, 7, 0, ".text", false },
    { "camera",                  "4C 8B 35 ? ? ? ? 33 FF 32 DB", mode::rip_deref, 3, 7, 1, ".text", false },
    { "bullet",                  "48 8B 05 ? ? ? ? F3 41 0F 10 19 F3 41 0F 10 41 04", mode::rip_deref, 3, 7, 1, ".text", true },
    { "aim_cped",                "48 8D 0D ? ? ? ? E8 ? ? ? ? 48 8B 0D ? ? ? ? 48 85 C9 74 05 E8 ? ? ? ? 8A CB", mode::rip_deref, 3, 7, 1, ".text", false },
    { "set_ped_in_to_vehicle",   "48 8D 0D ? ? ? ? E8 ? ? ? ? 48 8B C4 44 89 48 ? 44 89 40 ? 48 89 50 ? 48 89 48 ?", mode::rip_addr, 3, 7, 0, ".text", true },
    { "c_sky_settings",          "48 8D 0D ? ? ? ? E8 ? ? ? ? 83 25 ? ? ? ? 00 48 8D 0D ? ? ? ? F3", mode::rip_deref, 3, 7, 1, ".text", false },
};

struct result {
    std::string name;
    std::string section;
    bool        found = false;
    bool        experimental = false;
    int         candidates = 0;
    int         rejected = 0;
    uintptr_t   offset = 0;
    uintptr_t   resolved = 0;
    uintptr_t   final_ptr = 0;
    std::string note;
    std::vector<uintptr_t> passes;
    bool        stable = true;
};

struct options {
    DWORD       pid = 0;
    std::string out = "offsets";
    size_t      max_hits = 24;
    int         repeat = 2;
    int         timeout = 0;
    bool        no_deref = false;
    bool        quiet = false;
    std::vector<std::string> only;
};

static std::string hex(uintptr_t v) {
    std::ostringstream ss;
    ss << "0x" << std::hex << std::nouppercase << v;
    return ss.str();
}

static std::string now_stamp() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
    localtime_s(&tm, &t);
    char buf[32]{};
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}

static std::string file_stamp() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
    localtime_s(&tm, &t);
    char buf[32]{};
    std::strftime(buf, sizeof(buf), "%Y%m%d_%H%M%S", &tm);
    return buf;
}

static std::string build_from_path(const std::string& path) {
    if (!path.empty()) {
        DWORD sz = GetFileVersionInfoSizeA(path.c_str(), nullptr);
        if (sz) {
            std::vector<uint8_t> buf(sz);
            if (GetFileVersionInfoA(path.c_str(), 0, sz, buf.data())) {
                VS_FIXEDFILEINFO* fi = nullptr;
                UINT len = 0;
                if (VerQueryValueA(buf.data(), "\\", reinterpret_cast<void**>(&fi), &len) && fi) {
                    std::ostringstream ss;
                    ss << (fi->dwFileVersionLS & 0xFFFF);
                    return ss.str();
                }
            }
        }
        const size_t p = path.rfind("_b");
        if (p != std::string::npos) {
            std::string digits;
            for (size_t i = p + 2; i < path.size() && isdigit(static_cast<unsigned char>(path[i])); ++i)
                digits.push_back(path[i]);
            if (!digits.empty()) return digits;
        }
    }
    return "unknown";
}

static bool wanted(const options& o, const char* name) {
    if (o.only.empty()) return true;
    for (const auto& n : o.only) if (n == name) return true;
    return false;
}

// Returns true when the candidate survives every gate.
static bool try_candidate(HANDLE h, const memory::module_info& mi, const offset_def& def,
    uintptr_t hit, result& r) {
    uintptr_t addr = hit;
    if (def.m != mode::direct) {
        if (!memory::resolve_rip(h, hit, def.disp_off, def.instr_len, addr)) return false;
        if (!memory::in_module(addr, mi)) return false;
        if (def.m == mode::rip_addr && !memory::is_readable(h, addr, 1)) return false;
    }

    uintptr_t cur = addr;
    for (int i = 0; i < def.depth && !(i == 0 && false); ++i) {
        if (!memory::is_readable(h, cur, sizeof(uintptr_t))) return false;
        if (!memory::deref(h, cur, cur)) return false;
    }

    if (def.depth > 0) {
        if (!memory::is_readable(h, cur, sizeof(uintptr_t))) return false;
        uintptr_t vtable = 0;
        if (memory::read(h, cur, vtable) && !memory::in_module(vtable, mi))
            r.note = "vtable outside module";
    }

    r.resolved = addr;
    r.final_ptr = cur;
    r.offset = addr - mi.base;
    return true;
}

static result resolve_one(HANDLE h, const memory::module_info& mi, const offset_def& def, const options& o) {
    result r;
    r.name = def.name;
    r.section = def.section;
    r.experimental = def.experimental;

    memory::pattern p;
    if (!memory::compile_pattern(def.sig, p)) {
        r.note = "bad signature";
        return r;
    }

    uintptr_t start = 0;
    size_t size = 0;
    if (!memory::get_section_range(h, mi.base, def.section, start, size)) {
        r.note = std::string("section ") + def.section + " missing";
        return r;
    }

    auto hits = memory::scan(h, start, size, p, o.max_hits);
    r.candidates = static_cast<int>(hits.size());
    if (hits.empty()) {
        r.note = "pattern not found";
        return r;
    }

    for (uintptr_t hit : hits) {
        result probe;
        probe.name = r.name;
        if (try_candidate(h, mi, def, hit, probe)) {
            r.found = true;
            r.offset = probe.offset;
            r.resolved = probe.resolved;
            r.final_ptr = probe.final_ptr;
            r.note = probe.note;
            return r;
        }
        ++r.rejected;
    }

    r.note = "all candidates rejected";
    return r;
}

static bool parse_args(int argc, char** argv, options& o) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* what) -> const char* {
            if (i + 1 >= argc) {
                std::cout << "[x] " << what << " needs a value\n";
                return nullptr;
            }
            return argv[++i];
            };
        if (a == "-p" || a == "--pid") {
            const char* v = next("--pid"); if (!v) return false;
            o.pid = static_cast<DWORD>(strtoul(v, nullptr, 10));
        }
        else if (a == "-o" || a == "--out") {
            const char* v = next("--out"); if (!v) return false;
            o.out = v;
        }
        else if (a == "-n" || a == "--max-hits") {
            const char* v = next("--max-hits"); if (!v) return false;
            o.max_hits = static_cast<size_t>(strtoul(v, nullptr, 10));
        }
        else if (a == "-r" || a == "--repeat") {
            const char* v = next("--repeat"); if (!v) return false;
            o.repeat = atoi(v);
        }
        else if (a == "-t" || a == "--timeout") {
            const char* v = next("--timeout"); if (!v) return false;
            o.timeout = atoi(v);
        }
        else if (a == "--only") {
            const char* v = next("--only"); if (!v) return false;
            std::string list = v;
            size_t s = 0;
            while (s <= list.size()) {
                size_t e = list.find(',', s);
                if (e == std::string::npos) e = list.size();
                if (e > s) o.only.push_back(list.substr(s, e - s));
                s = e + 1;
            }
        }
        else if (a == "--no-deref") {
            o.no_deref = true;
        }
        else if (a == "--quiet") {
            o.quiet = true;
        }
        else if (a == "-h" || a == "--help") {
            std::cout <<
                "usage: fivem_offset_dumper [options]\n"
                "  -p, --pid <pid>        attach to a pid instead of waiting for the window\n"
                "  -o, --out <dir>        output directory (default: offsets)\n"
                "  -n, --max-hits <n>     candidates to try per signature (default 24)\n"
                "  -r, --repeat <n>       scan passes for stability check (default 2)\n"
                "  -t, --timeout <sec>    give up waiting for FiveM after n seconds\n"
                "      --only a,b,c       dump only these offsets\n"
                "      --no-deref         print static addresses only\n"
                "      --quiet            no per-offset console spam\n";
            return false;
        }
        else {
            std::cout << "[x] unknown option " << a << "\n";
            return false;
        }
    }
    if (o.repeat < 1) o.repeat = 1;
    if (!o.max_hits) o.max_hits = 1;
    return true;
}

static void write_header(const std::string& path, const std::string& build, const std::string& stamp,
    const memory::module_info& mi, const std::vector<result>& rs) {
    std::ofstream f(path, std::ios::trunc);
    if (!f) return;
    f << "// generated " << stamp << " | build " << build << "\n";
    f << "// module " << mi.path << " size " << hex(mi.size) << "\n";
    f << "// re-dump after every FiveM update\n";
    f << "#pragma once\n#include <cstdint>\n\nnamespace fivem_offsets {\n";
    f << "    constexpr uint32_t build = " << build << ";\n";
    for (const auto& r : rs) {
        f << "    constexpr uintptr_t " << r.name << " = ";
        if (r.found) f << hex(r.offset);
        else f << "0 /* " << r.note << " */";
        f << ";\n";
    }
    f << "}\n";
}

static void write_json(const std::string& path, const std::string& build, const std::string& stamp,
    const memory::module_info& mi, const std::vector<result>& rs) {
    std::ofstream f(path, std::ios::trunc);
    if (!f) return;
    f << "{\n  \"tool\": \"fivem_offset_dumper\",\n  \"generated\": \"" << stamp << "\",\n";
    f << "  \"build\": \"" << build << "\",\n";
    f << "  \"module\": \"" << mi.path << "\",\n  \"module_size\": " << mi.size << ",\n";
    f << "  \"offsets\": {\n";
    for (size_t i = 0; i < rs.size(); ++i) {
        const auto& r = rs[i];
        f << "    \"" << r.name << "\": {";
        if (r.found)
            f << "\"offset\": " << r.offset << ", \"static\": " << r.resolved
            << ", \"pointer\": " << r.final_ptr << ", \"stable\": " << (r.stable ? "true" : "false");
        else
            f << "\"offset\": null, \"error\": \"" << r.note << "\"";
        f << "}";
        if (i + 1 < rs.size()) f << ",";
        f << "\n";
    }
    f << "  }\n}\n";
}

static void write_ini(const std::string& path, const std::vector<result>& rs) {
    std::ofstream f(path, std::ios::trunc);
    if (!f) return;
    f << "[fivem]\n";
    for (const auto& r : rs) {
        if (r.found) f << r.name << "=" << hex(r.offset) << "\n";
    }
}

int main(int argc, char** argv) {
    options opt;
    if (!parse_args(argc, argv, opt)) { std::cin.get(); return 1; }

    SetConsoleTitleA("Fivem Offset Dumper - @const");
    HWND console = GetConsoleWindow();
    RECT rc;
    GetWindowRect(console, &rc);
    MoveWindow(console, rc.left, rc.top, 720, 480, TRUE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD dwMode = 0;
    GetConsoleMode(hOut, &dwMode);
    dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(hOut, dwMode);

    std::cout << "\033[94m  Fivem offset dumper - @const\033[0m\n\n";

    DWORD pid = opt.pid;
    if (!pid) {
        logger::log("Awaiting for FiveM...", logger::info);
        const auto begin = std::chrono::steady_clock::now();
        HWND wh = nullptr;
        while (!(wh = FindWindowA("grcWindow", nullptr))) {
            if (opt.timeout && std::chrono::steady_clock::now() - begin > std::chrono::seconds(opt.timeout)) {
                logger::log("timed out waiting for FiveM", logger::fail);
                std::cin.get();
                return 1;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }
        GetWindowThreadProcessId(wh, &pid);
    }
    if (!pid) { logger::log("no pid", logger::fail); std::cin.get(); return 1; }

    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) { logger::log("OpenProcess failed (run as admin?)", logger::fail); std::cin.get(); return 1; }

    memory::module_info mi;
    if (!memory::get_main_module(h, mi)) {
        logger::log("could not resolve main module", logger::fail);
        CloseHandle(h);
        std::cin.get();
        return 1;
    }

    const std::string build = build_from_path(mi.path);
    logger::log("target " + mi.path, logger::info);
    logger::log("build " + build + " | base " + hex(mi.base) + " | size " + hex(mi.size), logger::info);

    std::vector<result> rs;
    for (const auto& def : g_offsets) {
        if (!wanted(opt, def.name)) continue;
        result r;
        r.name = def.name;
        r.found = false;
        r.note = "skipped";
        rs.push_back(r);
    }

    for (int pass = 0; pass < opt.repeat; ++pass) {
        if (pass && !opt.quiet) logger::log("pass " + std::to_string(pass + 1) + "/" + std::to_string(opt.repeat), logger::info);
        size_t idx = 0;
        for (const auto& def : g_offsets) {
            if (!wanted(opt, def.name)) continue;
            result r = resolve_one(h, mi, def, opt);
            if (opt.no_deref) { r.final_ptr = 0; }
            result& slot = rs[idx++];
            if (pass == 0) {
                slot = r;
            }
            else {
                slot.candidates = std::max(slot.candidates, r.candidates);
                if (!r.found || !slot.found || r.offset != slot.offset) {
                    slot.stable = false;
                    if (r.found && !slot.found) slot = r;
                }
            }
            if (!opt.quiet) {
                if (r.found) {
                    logger::log(r.name + ": " + hex(r.offset) + (r.stable ? "" : " (unstable)"), logger::success);
                }
                else {
                    logger::log(r.name + ": " + r.note + " [" + std::to_string(r.candidates) + " cand, "
                        + std::to_string(r.rejected) + " rejected]", logger::fail);
                }
            }
        }
    }

    CloseHandle(h);

    const std::string stamp = now_stamp();
    CreateDirectoryA(opt.out.c_str(), nullptr);
    const std::string base = opt.out + "\\offsets_" + build + "_" + file_stamp();
    write_header(base + ".hpp", build, stamp, mi, rs);
    write_json(base + ".json", build, stamp, mi, rs);
    write_ini(base + ".ini", rs);

    std::cout << "\n";
    int good = 0, bad = 0;
    for (const auto& r : rs) (r.found ? good : bad)++;
    logger::log("summary: " + std::to_string(good) + " resolved, " + std::to_string(bad) + " failed", logger::info);
    for (const auto& r : rs) if (r.experimental && r.found)
        logger::log("experimental signature still valid: " + r.name, logger::info);
    logger::log("written: " + base + ".{hpp,json,ini}", logger::success);

    std::cin.get();
    return 0;
}
