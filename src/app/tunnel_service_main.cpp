// scshr-tunnel.exe — the host process of the WireGuard tunnel service (`WireGuardTunnel$scshr`).
//
// It exists so that the always-on service does not run as `scshr.exe`: with the same image name the
// service looked like a leftover of the application in Task Manager (and was killed as one, taking the
// tunnel down), and it kept the application binary locked. This process only loads upstream's
// tunnel.dll from its own directory and hands it the configuration; everything else stays in scshr.exe.
//
//   scshr-tunnel.exe /wireguard-service "<path to scshr.conf>"
#include "common/utf8.h"

#include <windows.h>

#include <string>

// argv is UTF-8: the process runs with the UTF-8 active code page (its manifest).
int main(int argc, char** argv) {
    if (argc != 3 || std::string(argv[1]) != "/wireguard-service") return 2;
    std::string dir(MAX_PATH, '\0');
    const DWORD n = GetModuleFileNameA(nullptr, dir.data(), DWORD(dir.size()));
    if (n == 0 || n >= dir.size()) return int(GetLastError());
    dir.resize(n);
    dir.resize(dir.find_last_of("\\/") + 1);
    HMODULE lib = LoadLibraryA((dir + "tunnel.dll").c_str());
    if (!lib) return int(GetLastError());
    using SvcFn = BOOL(__cdecl*)(LPCWSTR);
    auto svc = reinterpret_cast<SvcFn>(reinterpret_cast<void*>(GetProcAddress(lib, "WireGuardTunnelService")));
    if (!svc) return int(ERROR_PROC_NOT_FOUND);
    return svc(scshr::to_utf16(argv[2]).c_str()) ? 0 : 1;
}
