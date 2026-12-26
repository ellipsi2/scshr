#include "tunnel/win_tunnel.h"

#include "common/log.h"
#include "common/utf8.h"

#include <winsock2.h>   // must precede iphlpapi.h for the netioapi (route table) declarations
#include <ws2tcpip.h>
#include <windows.h>

#include <aclapi.h>
#include <dpapi.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>

#include "wireguard.h"   // WireGuardNT 1.1 adapter API (third_party/wireguard)

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "iphlpapi.lib")

namespace scshr::tunnel {
namespace {

// SYSTEM and the local Administrators group, full control, inheritable, DACL protected from
// inheritance so nothing an installer left on %ProgramData% widens it.
constexpr const char* kSecureSddl = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
constexpr const char* kServiceName = "WireGuardTunnel$scshr";
constexpr const char* kServiceDisplay = "scshr WireGuard Tunnel";

[[noreturn]] void fail(const std::string& what, DWORD err = GetLastError()) {
    char buf[256] = {};
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, err,
                   MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), buf, sizeof buf - 1, nullptr);
    for (char* p = buf; *p; ++p) if (*p == '\r' || *p == '\n') *p = ' ';
    throw std::runtime_error(what + " (0x" + [&] { char h[16]; snprintf(h, sizeof h, "%08lx", err); return std::string(h); }() + ": " + buf + ")");
}

}  // namespace

std::string exe_path() {
    std::string buf(MAX_PATH, '\0');
    for (;;) {
        const DWORD n = GetModuleFileNameA(nullptr, buf.data(), DWORD(buf.size()));
        if (n == 0) fail("GetModuleFileName failed");
        if (n < buf.size()) { buf.resize(n); return buf; }
        buf.resize(buf.size() * 2);
    }
}

std::string exe_dir() {
    std::string p = exe_path();
    const size_t slash = p.find_last_of("\\/");
    return slash == std::string::npos ? "." : p.substr(0, slash);
}

struct SecurityAttributes {
    SECURITY_ATTRIBUTES sa{};
    PSECURITY_DESCRIPTOR sd = nullptr;
    SecurityAttributes() {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(kSecureSddl, SDDL_REVISION_1, &sd, nullptr))
            fail("building the scshr security descriptor failed");
        sa.nLength = sizeof sa;
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
    }
    ~SecurityAttributes() { if (sd) LocalFree(sd); }
    SecurityAttributes(const SecurityAttributes&) = delete;
    SecurityAttributes& operator=(const SecurityAttributes&) = delete;
};

// Re-applies the restrictive DACL to an existing path (first run may have created it differently).
void harden(const std::string& path, SE_OBJECT_TYPE type) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(kSecureSddl, SDDL_REVISION_1, &sd, nullptr))
        fail("building the scshr security descriptor failed");
    PACL dacl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    const bool got = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present;
    const DWORD rc = got ? SetNamedSecurityInfoA(const_cast<char*>(path.c_str()), type,
                                                 DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                                 nullptr, nullptr, dacl, nullptr)
                         : ERROR_INVALID_PARAMETER;
    LocalFree(sd);
    if (rc != ERROR_SUCCESS) fail("restricting permissions on " + path + " failed", rc);
}

void ensure_secure_dir(const std::string& dir) {
    SecurityAttributes sa;
    if (!CreateDirectoryA(dir.c_str(), &sa.sa)) {
        const DWORD err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS) fail("creating " + dir + " failed", err);
        harden(dir, SE_FILE_OBJECT);
    }
}

void write_secure_file(const std::string& path, const std::string& data) {
    SecurityAttributes sa;
    HANDLE h = CreateFileA(path.c_str(), GENERIC_WRITE, 0, &sa.sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) fail("writing " + path + " failed");
    DWORD written = 0;
    const BOOL ok = WriteFile(h, data.data(), DWORD(data.size()), &written, nullptr) && written == data.size();
    const DWORD err = GetLastError();
    CloseHandle(h);
    if (!ok) fail("writing " + path + " failed", err);
    harden(path, SE_FILE_OBJECT);
}

std::optional<std::string> read_file(const std::string& path) {
    HANDLE h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::nullopt;
    std::string out;
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(h, buf, sizeof buf, &n, nullptr) && n) out.append(buf, n);
    CloseHandle(h);
    return out;
}

namespace {

std::string dpapi_protect(const std::string& plain) {
    DATA_BLOB in{DWORD(plain.size()), reinterpret_cast<BYTE*>(const_cast<char*>(plain.data()))}, out{};
    if (!CryptProtectData(&in, to_utf16("scshr WireGuard identity").c_str(), nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE, &out))
        fail("DPAPI protect failed");
    std::string s(reinterpret_cast<char*>(out.pbData), out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return s;
}

std::string dpapi_unprotect(const std::string& blob) {
    DATA_BLOB in{DWORD(blob.size()), reinterpret_cast<BYTE*>(const_cast<char*>(blob.data()))}, out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE, &out))
        fail("DPAPI unprotect failed (identity unreadable on this machine)");
    std::string s(reinterpret_cast<char*>(out.pbData), out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return s;
}

std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\r' || s[a] == '\n' || s[a] == '\t')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\r' || s[b - 1] == '\n' || s[b - 1] == '\t')) --b;
    return s.substr(a, b - a);
}

struct ScHandle {
    SC_HANDLE h = nullptr;
    explicit ScHandle(SC_HANDLE x = nullptr) : h(x) {}
    ~ScHandle() { if (h) CloseServiceHandle(h); }
    ScHandle(const ScHandle&) = delete;
    ScHandle& operator=(const ScHandle&) = delete;
    operator SC_HANDLE() const { return h; }
};

// The service runs from scshr-tunnel.exe next to scshr.exe (see src/app/tunnel_service_main.cpp).
std::string service_host_path() { return exe_dir() + "\\scshr-tunnel.exe"; }

std::string service_command() {
    return "\"" + service_host_path() + "\" /wireguard-service \"" + paths().conf + "\"";
}

// The command line the installed service currently has, or "" when it does not exist.
std::string installed_service_command() {
    ScHandle scm(OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return "";
    ScHandle svc(OpenServiceA(scm, kServiceName, SERVICE_QUERY_CONFIG));
    if (!svc) return "";
    DWORD need = 0;
    QueryServiceConfigA(svc, nullptr, 0, &need);
    if (need == 0) return "";
    std::vector<BYTE> buf(need);
    auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGA*>(buf.data());
    if (!QueryServiceConfigA(svc, cfg, need, &need) || !cfg->lpBinaryPathName) return "";
    return cfg->lpBinaryPathName;
}

bool luid_for_tunnel(NET_LUID& luid) {
    return ConvertInterfaceAliasToLuid(to_utf16(kTunnelName).c_str(), &luid) == NO_ERROR;
}

bool sockaddr_from_ipv4(const std::string& ip, SOCKADDR_INET& sa) {
    ZeroMemory(&sa, sizeof sa);
    sa.si_family = AF_INET;
    return inet_pton(AF_INET, ip.c_str(), &sa.Ipv4.sin_addr) == 1;
}

bool best_route_luid(const std::string& ip, NET_LUID& out_luid, uint8_t& out_prefix) {
    SOCKADDR_INET dest{};
    if (!sockaddr_from_ipv4(ip, dest)) return false;
    MIB_IPFORWARD_ROW2 row{};
    SOCKADDR_INET src{};
    if (GetBestRoute2(nullptr, 0, nullptr, &dest, 0, &row, &src) != NO_ERROR) return false;
    out_luid = row.InterfaceLuid;
    out_prefix = row.DestinationPrefix.PrefixLength;
    return true;
}

}  // namespace

Paths paths() {
    static Paths p = [] {
        PWSTR pd = nullptr;
        if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &pd))) fail("locating %ProgramData% failed");
        Paths q;
        q.dir = from_utf16(pd) + "\\scshr";
        CoTaskMemFree(pd);
        q.conf = q.dir + "\\" + std::string(kTunnelName) + ".conf";
        q.identity = q.dir + "\\identity.dpapi";
        q.pubkey = q.dir + "\\identity.pub";
        q.state = q.dir + "\\tunnel.state";
        return q;
    }();
    return p;
}

bool is_elevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION e{};
    DWORD n = 0;
    const bool ok = GetTokenInformation(tok, TokenElevation, &e, sizeof e, &n) && e.TokenIsElevated;
    CloseHandle(tok);
    return ok;
}

int relaunch_elevated(int argc, char** argv) {
    std::string args;
    for (int i = 1; i < argc; ++i) {
        if (i > 1) args += ' ';
        const std::string a = argv[i];
        args += a.find(' ') == std::string::npos ? a : ("\"" + a + "\"");
    }
    SHELLEXECUTEINFOA si{};
    si.cbSize = sizeof si;
    si.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    si.lpVerb = "runas";
    const std::string exe = exe_path();
    si.lpFile = exe.c_str();
    si.lpParameters = args.c_str();
    si.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExA(&si)) {
        const DWORD err = GetLastError();
        if (err == ERROR_CANCELLED) throw std::runtime_error("elevation was declined — scshr init needs Administrator to install the tunnel service");
        fail("relaunching elevated failed", err);
    }
    WaitForSingleObject(si.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(si.hProcess, &code);
    CloseHandle(si.hProcess);
    return int(code);
}

Components validate_components() {
    Components c;
    c.tunnel_dll = exe_dir() + "\\tunnel.dll";
    c.wireguard_dll = exe_dir() + "\\wireguard.dll";
    for (const std::string* p : {&c.tunnel_dll, &c.wireguard_dll}) {
        if (GetFileAttributesA(p->c_str()) == INVALID_FILE_ATTRIBUTES)
            throw std::runtime_error("bundled WireGuard component missing: " + *p +
                                     "\n  run tools/fetch_deps.ps1 (pins WireGuardNT 1.1 + wireguard-windows v0.6.1) and rebuild");
    }
    if (GetFileAttributesA(service_host_path().c_str()) == INVALID_FILE_ATTRIBUTES)
        throw std::runtime_error("the tunnel service host is missing: " + service_host_path() +
                                 "\n  scshr-tunnel.exe must sit next to scshr.exe (it is part of the build and the package)");
    return c;
}

KeyPair generate_keypair(const Components& c) {
    // tunnel.dll is a Go DLL: its runtime spawns threads that outlive any exported call, so the
    // module is loaded once and deliberately never unloaded. FreeLibrary here unmaps code those
    // threads are still executing, which faults at an unpredictable point later in the process.
    static HMODULE lib = LoadLibraryA(c.tunnel_dll.c_str());
    if (!lib) fail("loading tunnel.dll failed");
    using GenFn = void(__cdecl*)(BYTE*, BYTE*);
    auto gen = reinterpret_cast<GenFn>(reinterpret_cast<void*>(GetProcAddress(lib, "WireGuardGenerateKeypair")));
    if (!gen) throw std::runtime_error("tunnel.dll does not export WireGuardGenerateKeypair");
    BYTE pub[32] = {}, priv[32] = {};
    gen(pub, priv);
    KeyPair kp{base64_std_encode(std::string(reinterpret_cast<char*>(pub), 32)),
               base64_std_encode(std::string(reinterpret_cast<char*>(priv), 32))};
    SecureZeroMemory(priv, sizeof priv);
    if (!valid_wg_key(kp.public_key) || !valid_wg_key(kp.private_key)) throw std::runtime_error("tunnel.dll produced an invalid keypair");
    return kp;
}

KeyPair load_or_create_identity(const Components& c, bool& created) {
    ensure_secure_dir(paths().dir);
    const auto blob = read_file(paths().identity);
    const auto pub = read_file(paths().pubkey);
    if (blob && pub) {
        KeyPair kp{trim(*pub), dpapi_unprotect(*blob)};
        if (!valid_wg_key(kp.public_key) || !valid_wg_key(kp.private_key))
            throw std::runtime_error("stored scshr identity is corrupt — run `scshr tunnel uninstall --reset-identity` to start over");
        created = false;
        return kp;
    }
    if (blob || pub) throw std::runtime_error("scshr identity is half-written — run `scshr tunnel uninstall --reset-identity` to start over");
    KeyPair kp = generate_keypair(c);
    write_secure_file(paths().identity, dpapi_protect(kp.private_key));
    write_secure_file(paths().pubkey, kp.public_key + "\n");
    created = true;
    return kp;
}

std::optional<TunnelState> load_state() {
    const auto text = read_file(paths().state);
    if (!text) return std::nullopt;
    TunnelState s;
    size_t pos = 0;
    bool any = false;
    while (pos < text->size()) {
        size_t nl = text->find('\n', pos);
        if (nl == std::string::npos) nl = text->size();
        const std::string line = trim(text->substr(pos, nl - pos));
        pos = nl + 1;
        const size_t eq = line.find('=');
        if (line.empty() || eq == std::string::npos) continue;
        const std::string k = line.substr(0, eq), v = line.substr(eq + 1);
        if (k == "local_public_key") s.local_public_key = v;
        else if (k == "peer_public_key") s.peer_public_key = v;
        else if (k == "endpoint_host") s.endpoint_host = v;
        else if (k == "endpoint_port") s.endpoint_port = uint16_t(std::strtoul(v.c_str(), nullptr, 10));
        else if (k == "win_ip") s.win_ip = v;
        else if (k == "mac_ip") s.mac_ip = v;
        else continue;
        any = true;
    }
    if (!any || s.peer_public_key.empty()) return std::nullopt;
    return s;
}

void save_state(const TunnelState& s) {
    ensure_secure_dir(paths().dir);
    const std::string text = "local_public_key=" + s.local_public_key + "\npeer_public_key=" + s.peer_public_key +
                             "\nendpoint_host=" + s.endpoint_host + "\nendpoint_port=" + std::to_string(s.endpoint_port) +
                             "\nwin_ip=" + s.win_ip + "\nmac_ip=" + s.mac_ip + "\n";
    write_secure_file(paths().state, text);
}

bool write_conf_if_changed(const std::string& rendered) {
    ensure_secure_dir(paths().dir);
    const auto existing = read_file(paths().conf);
    if (existing && *existing == rendered) return false;
    write_secure_file(paths().conf, rendered);
    return true;
}

std::optional<std::string> read_conf() { return read_file(paths().conf); }

void restore_conf(const std::optional<std::string>& previous) {
    if (previous) write_secure_file(paths().conf, *previous);
    else DeleteFileA(paths().conf.c_str());
}

ServiceState service_state() {
    ScHandle scm(OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return ServiceState::Absent;
    ScHandle svc(OpenServiceA(scm, kServiceName, SERVICE_QUERY_STATUS));
    if (!svc) return ServiceState::Absent;
    SERVICE_STATUS st{};
    if (!QueryServiceStatus(svc, &st)) return ServiceState::Other;
    switch (st.dwCurrentState) {
        case SERVICE_STOPPED: return ServiceState::Stopped;
        case SERVICE_START_PENDING: return ServiceState::StartPending;
        case SERVICE_RUNNING: return ServiceState::Running;
        default: return ServiceState::Other;
    }
}

bool install_service() {
    ScHandle scm(OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT));
    if (!scm) fail("opening the service manager failed");
    const std::string cmd = service_command();
    // SERVICE_SID_TYPE_UNRESTRICTED is mandatory for the embeddable tunnel service.
    SERVICE_SID_INFO sid{SERVICE_SID_TYPE_UNRESTRICTED};

    ScHandle existing(OpenServiceA(scm, kServiceName, SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG));
    if (existing) {
        // A different command line (an older install ran the service as scshr.exe, or the folder
        // moved) only takes effect on the next start: tell the caller so it restarts the service.
        const bool binary_changed = installed_service_command() != cmd;
        if (!ChangeServiceConfigA(existing, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                  cmd.c_str(), nullptr, nullptr, "Nsi\0TcpIp\0\0", nullptr, nullptr, kServiceDisplay))
            fail("reconfiguring the scshr tunnel service failed");
        if (!ChangeServiceConfig2A(existing, SERVICE_CONFIG_SERVICE_SID_INFO, &sid))
            fail("setting the service SID type failed");
        return binary_changed;
    }
    ScHandle svc(CreateServiceA(scm, kServiceName, kServiceDisplay, SERVICE_CHANGE_CONFIG | SERVICE_START,
                                SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                cmd.c_str(), nullptr, nullptr, "Nsi\0TcpIp\0\0", nullptr, nullptr));
    if (!svc) fail("creating the scshr tunnel service failed");
    if (!ChangeServiceConfig2A(svc, SERVICE_CONFIG_SERVICE_SID_INFO, &sid))
        fail("setting the service SID type failed");
    return true;
}

void start_service() {
    ScHandle scm(OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) fail("opening the service manager failed");
    ScHandle svc(OpenServiceA(scm, kServiceName, SERVICE_START | SERVICE_QUERY_STATUS));
    if (!svc) fail("opening the scshr tunnel service failed");
    if (!StartServiceA(svc, 0, nullptr)) {
        const DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) fail("starting the scshr tunnel service failed", err);
    }
    for (int i = 0; i < 100; ++i) {
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) return;
        Sleep(100);
    }
    throw std::runtime_error("the scshr tunnel service did not reach the running state within 10 s");
}

void stop_service() {
    ScHandle scm(OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return;
    ScHandle svc(OpenServiceA(scm, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS));
    if (!svc) return;
    SERVICE_STATUS st{};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    for (int i = 0; i < 100; ++i) {
        if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) return;
        Sleep(100);
    }
}

void delete_service() {
    ScHandle scm(OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return;
    ScHandle svc(OpenServiceA(scm, kServiceName, DELETE));
    if (svc) DeleteService(svc);
}

namespace {

// WireGuardNT has no userspace-API pipe: tunnel.dll drives the kernel driver directly, so peer and
// handshake state is read (and the endpoint corrected) through wireguard.dll's adapter API. The DLL
// stays loaded for the process lifetime (same reason as tunnel.dll).
struct WgApi {
    using OpenFn = WIREGUARD_ADAPTER_HANDLE(WINAPI*)(LPCWSTR);
    using CloseFn = VOID(WINAPI*)(WIREGUARD_ADAPTER_HANDLE);
    using GetFn = BOOL(WINAPI*)(WIREGUARD_ADAPTER_HANDLE, WIREGUARD_INTERFACE*, DWORD*);
    using SetFn = BOOL(WINAPI*)(WIREGUARD_ADAPTER_HANDLE, const WIREGUARD_INTERFACE*, DWORD);
    bool loaded = false;
    OpenFn open = nullptr;
    CloseFn close = nullptr;
    GetFn get = nullptr;
    SetFn set = nullptr;
};

const WgApi& wg_api() {
    static const WgApi api = [] {
        WgApi a;
        const HMODULE lib = LoadLibraryA((exe_dir() + "\\wireguard.dll").c_str());
        if (!lib) return a;
        a.loaded = true;
        a.open = reinterpret_cast<WgApi::OpenFn>(reinterpret_cast<void*>(GetProcAddress(lib, "WireGuardOpenAdapter")));
        a.close = reinterpret_cast<WgApi::CloseFn>(reinterpret_cast<void*>(GetProcAddress(lib, "WireGuardCloseAdapter")));
        a.get = reinterpret_cast<WgApi::GetFn>(reinterpret_cast<void*>(GetProcAddress(lib, "WireGuardGetConfiguration")));
        a.set = reinterpret_cast<WgApi::SetFn>(reinterpret_cast<void*>(GetProcAddress(lib, "WireGuardSetConfiguration")));
        return a;
    }();
    return api;
}

WIREGUARD_ADAPTER_HANDLE open_tunnel_adapter(const WgApi& wg, std::string& error) {
    if (!wg.loaded) { error = "wireguard.dll could not be loaded"; return nullptr; }
    if (!wg.open || !wg.close || !wg.get) { error = "wireguard.dll is missing the adapter API"; return nullptr; }
    WIREGUARD_ADAPTER_HANDLE adapter = wg.open(to_utf16(kTunnelName).c_str());
    if (!adapter) {
        const DWORD err = GetLastError();
        error = err == ERROR_FILE_NOT_FOUND ? "tunnel is not running" :
                err == ERROR_ACCESS_DENIED  ? "tunnel status needs Administrator" : "cannot reach the tunnel";
    }
    return adapter;
}

}  // namespace

bool query_status(TunnelStatus& out, std::string& error) {
    const WgApi& wg = wg_api();
    WIREGUARD_ADAPTER_HANDLE adapter = open_tunnel_adapter(wg, error);
    if (!adapter) return false;
    // DWORD64 elements keep the buffer 8-aligned, which the WIREGUARD_* structs require.
    std::vector<DWORD64> mem(512);
    DWORD bytes = DWORD(mem.size() * sizeof(DWORD64));
    while (!wg.get(adapter, reinterpret_cast<WIREGUARD_INTERFACE*>(mem.data()), &bytes)) {
        if (GetLastError() != ERROR_MORE_DATA) {
            wg.close(adapter);
            error = "reading the tunnel configuration failed";
            return false;
        }
        mem.resize((bytes + sizeof(DWORD64) - 1) / sizeof(DWORD64));
        bytes = DWORD(mem.size() * sizeof(DWORD64));
    }
    wg.close(adapter);

    const auto* iface = reinterpret_cast<const WIREGUARD_INTERFACE*>(mem.data());
    TunnelStatus st;
    if (iface->Flags & WIREGUARD_INTERFACE_HAS_PUBLIC_KEY)
        st.interface_public_key = base64_std_encode(std::string(reinterpret_cast<const char*>(iface->PublicKey), WIREGUARD_KEY_LENGTH));
    st.listen_port = iface->ListenPort;

    // Exactly one peer is expected; anything beyond the first is ignored on purpose, and a
    // configuration with none leaves the peer fields empty so the caller refuses the session.
    if (iface->PeersCount > 0) {
        const auto* peer = reinterpret_cast<const WIREGUARD_PEER*>(reinterpret_cast<const char*>(iface) + sizeof(WIREGUARD_INTERFACE));
        if (peer->Flags & WIREGUARD_PEER_HAS_PUBLIC_KEY)
            st.peer_public_key = base64_std_encode(std::string(reinterpret_cast<const char*>(peer->PublicKey), WIREGUARD_KEY_LENGTH));
        st.persistent_keepalive = peer->PersistentKeepalive;
        st.rx_bytes = peer->RxBytes;
        st.tx_bytes = peer->TxBytes;
        // 100 ns intervals since 1601-01-01 UTC → Unix seconds; 0 means "never handshaked".
        st.last_handshake_unix = peer->LastHandshake ? int64_t((peer->LastHandshake - 116444736000000000ULL) / 10000000ULL) : 0;
        char text[INET6_ADDRSTRLEN] = {};
        if (peer->Endpoint.si_family == AF_INET &&
            InetNtopA(AF_INET, &peer->Endpoint.Ipv4.sin_addr, text, sizeof text))
            st.endpoint = std::string(text) + ":" + std::to_string(ntohs(peer->Endpoint.Ipv4.sin_port));
        else if (peer->Endpoint.si_family == AF_INET6 &&
                 InetNtopA(AF_INET6, &peer->Endpoint.Ipv6.sin6_addr, text, sizeof text))
            st.endpoint = "[" + std::string(text) + "]:" + std::to_string(ntohs(peer->Endpoint.Ipv6.sin6_port));
        if (peer->AllowedIPsCount > 0) {
            const auto* aip = reinterpret_cast<const WIREGUARD_ALLOWED_IP*>(reinterpret_cast<const char*>(peer) + sizeof(WIREGUARD_PEER));
            char ip[INET6_ADDRSTRLEN] = {};
            if (aip->AddressFamily == AF_INET && InetNtopA(AF_INET, &aip->Address.V4, ip, sizeof ip))
                st.allowed_ip = std::string(ip) + "/" + std::to_string(aip->Cidr);
            else if (aip->AddressFamily == AF_INET6 && InetNtopA(AF_INET6, &aip->Address.V6, ip, sizeof ip))
                st.allowed_ip = std::string(ip) + "/" + std::to_string(aip->Cidr);
        }
    }
    st.valid = !st.interface_public_key.empty();
    if (!st.valid) { error = "the tunnel reported no interface key"; return false; }
    out = st;
    return true;
}

bool set_peer_endpoint(const std::string& ipv4, uint16_t port, std::string& error) {
    TunnelStatus st;
    if (!query_status(st, error)) return false;
    std::string key;
    if (st.peer_public_key.empty() || !wg_key_bytes(st.peer_public_key, key) || key.size() != WIREGUARD_KEY_LENGTH) {
        error = "the tunnel has no peer";
        return false;
    }
    SOCKADDR_INET endpoint{};
    if (!sockaddr_from_ipv4(ipv4, endpoint)) { error = "not an IPv4 address: " + ipv4; return false; }
    endpoint.Ipv4.sin_port = htons(port);

    const WgApi& wg = wg_api();
    if (!wg.set) { error = "wireguard.dll is missing WireGuardSetConfiguration"; return false; }
    // The peer follows the interface directly, as WireGuardGetConfiguration lays it out. Interface
    // flags 0 and UPDATE_ONLY leave keys, port, keepalive and allowed IPs exactly as configured.
    struct Config {
        WIREGUARD_INTERFACE iface;
        WIREGUARD_PEER peer;
    } cfg{};
    static_assert(sizeof(Config) == sizeof(WIREGUARD_INTERFACE) + sizeof(WIREGUARD_PEER), "peer must follow the interface");
    cfg.iface.PeersCount = 1;
    cfg.peer.Flags = WIREGUARD_PEER_HAS_PUBLIC_KEY | WIREGUARD_PEER_HAS_ENDPOINT | WIREGUARD_PEER_UPDATE_ONLY;
    std::memcpy(cfg.peer.PublicKey, key.data(), WIREGUARD_KEY_LENGTH);
    cfg.peer.Endpoint = endpoint;

    WIREGUARD_ADAPTER_HANDLE adapter = open_tunnel_adapter(wg, error);
    if (!adapter) return false;
    const BOOL ok = wg.set(adapter, &cfg.iface, DWORD(sizeof cfg));
    const DWORD err = GetLastError();
    wg.close(adapter);
    if (!ok) { error = "setting the tunnel endpoint failed (error " + std::to_string(err) + ")"; return false; }
    return true;
}

RouteAudit audit_routes(const std::string& peer_ip) {
    RouteAudit a;
    NET_LUID tun{};
    if (!luid_for_tunnel(tun)) {
        a.problems.push_back("the scshr tunnel adapter is not present");
        return a;
    }
    a.tunnel_interface_present = true;

    NET_LUID via{};
    uint8_t prefix = 0;
    if (best_route_luid(peer_ip, via, prefix) && via.Value == tun.Value && prefix == 32) a.peer_route_via_tunnel = true;
    else a.problems.push_back(peer_ip + " does not route through the scshr tunnel as a /32");

    // No default route may be bound to our adapter (that would make it a full VPN).
    a.no_default_route_on_tunnel = true;
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(AF_UNSPEC, &table) == NO_ERROR && table) {
        for (ULONG i = 0; i < table->NumEntries; ++i) {
            const MIB_IPFORWARD_ROW2& r = table->Table[i];
            if (r.InterfaceLuid.Value == tun.Value && r.DestinationPrefix.PrefixLength == 0) {
                a.no_default_route_on_tunnel = false;
                a.problems.push_back("a default route is bound to the scshr tunnel adapter");
                break;
            }
        }
        FreeMibTable(table);
    } else {
        a.no_default_route_on_tunnel = false;
        a.problems.push_back("could not read the system routing table");
    }

    // Ordinary Internet traffic must still leave over the normal network.
    NET_LUID pub{};
    uint8_t pub_prefix = 0;
    if (best_route_luid("1.1.1.1", pub, pub_prefix) && pub.Value != tun.Value) a.internet_bypasses_tunnel = true;
    else a.problems.push_back("public Internet traffic would be routed into the scshr tunnel");

    // The adapter must publish no DNS servers (we never write a DNS= line).
    ULONG size = 16 * 1024;
    std::vector<char> mem(size);
    ULONG rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
                                    nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(mem.data()), &size);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        mem.resize(size);
        rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
                                  nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(mem.data()), &size);
    }
    if (rc == NO_ERROR) {
        bool found = false;
        std::string published;
        for (auto* p = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(mem.data()); p; p = p->Next) {
            if (p->Luid.Value != tun.Value) continue;
            found = true;
            for (auto* d = p->FirstDnsServerAddress; d; d = d->Next) {
                char text[INET6_ADDRSTRLEN] = {};
                const auto* sa = d->Address.lpSockaddr;
                if (!sa) continue;
                if (sa->sa_family == AF_INET)
                    InetNtopA(AF_INET, &reinterpret_cast<const sockaddr_in*>(sa)->sin_addr, text, sizeof text);
                else if (sa->sa_family == AF_INET6)
                    InetNtopA(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, text, sizeof text);
                else
                    continue;
                // Windows reports fec0:0:0:ffff::1-3 on every adapter whose IPv6 DNS is unset;
                // they are its built-in placeholder list, not servers this adapter publishes.
                if (std::strcmp(text, "fec0:0:0:ffff::1") == 0 || std::strcmp(text, "fec0:0:0:ffff::2") == 0 ||
                    std::strcmp(text, "fec0:0:0:ffff::3") == 0)
                    continue;
                if (!published.empty()) published += ", ";
                published += text;
            }
            break;
        }
        a.no_dns_on_tunnel = found && published.empty();
        if (!found) a.problems.push_back("the scshr tunnel adapter was not found while checking DNS");
        else if (!published.empty()) a.problems.push_back("the scshr tunnel adapter publishes DNS servers: " + published);
    } else {
        a.problems.push_back("could not enumerate network adapters");
    }
    return a;
}

int run_tunnel_service(const std::string& conf_path) {
    // Runs inside the service process: hand the configuration straight to upstream's tunnel.dll.
    const std::string dll = exe_dir() + "\\tunnel.dll";
    HMODULE lib = LoadLibraryA(dll.c_str());
    if (!lib) return int(GetLastError());
    using SvcFn = BOOL(__cdecl*)(LPCWSTR);
    auto svc = reinterpret_cast<SvcFn>(reinterpret_cast<void*>(GetProcAddress(lib, "WireGuardTunnelService")));
    if (!svc) return int(ERROR_PROC_NOT_FOUND);
    return svc(to_utf16(conf_path).c_str()) ? 0 : 1;
}

void uninstall(bool reset_identity, std::vector<std::string>& removed) {
    if (service_state() != ServiceState::Absent) {
        stop_service();
        delete_service();
        removed.push_back("service " + std::string(kServiceName));
    }
    const Paths p = paths();
    std::vector<std::string> files{p.conf, p.state};
    if (reset_identity) { files.push_back(p.identity); files.push_back(p.pubkey); }
    for (const std::string& f : files) {
        if (DeleteFileA(f.c_str())) removed.push_back(f);
    }
    RemoveDirectoryA(p.dir.c_str());   // only succeeds if nothing of ours is left
}

}  // namespace scshr::tunnel
