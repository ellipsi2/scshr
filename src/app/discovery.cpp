#include "app/discovery.h"

#include <windows.h>
#include <windns.h>

#include <algorithm>
#include <cctype>
#include <memory>
#include <mutex>

namespace scshr::app {
namespace {

using BrowseFn = DNS_STATUS(WINAPI*)(PDNS_SERVICE_BROWSE_REQUEST, PDNS_SERVICE_CANCEL);
using BrowseCancelFn = DNS_STATUS(WINAPI*)(PDNS_SERVICE_CANCEL);
using ResolveFn = DNS_STATUS(WINAPI*)(PDNS_SERVICE_RESOLVE_REQUEST, PDNS_SERVICE_CANCEL);
using FreeInstanceFn = VOID(WINAPI*)(PDNS_SERVICE_INSTANCE);
using DnsFreeFn = VOID(WINAPI*)(PVOID, DNS_FREE_TYPE);

struct DnsSd {
    BrowseFn browse = nullptr;
    BrowseCancelFn browse_cancel = nullptr;
    ResolveFn resolve = nullptr;
    FreeInstanceFn free_instance = nullptr;
    DnsFreeFn dns_free = nullptr;
    bool ok() const { return browse && browse_cancel && resolve && free_instance && dns_free; }
};

const DnsSd& dnssd() {
    static const DnsSd api = [] {
        DnsSd a;
        HMODULE m = LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!m) return a;
        a.browse = reinterpret_cast<BrowseFn>(GetProcAddress(m, "DnsServiceBrowse"));
        a.browse_cancel = reinterpret_cast<BrowseCancelFn>(GetProcAddress(m, "DnsServiceBrowseCancel"));
        a.resolve = reinterpret_cast<ResolveFn>(GetProcAddress(m, "DnsServiceResolve"));
        a.free_instance = reinterpret_cast<FreeInstanceFn>(GetProcAddress(m, "DnsServiceFreeInstance"));
        a.dns_free = reinterpret_cast<DnsFreeFn>(GetProcAddress(m, "DnsFree"));
        return a;
    }();
    return api;
}

std::string narrow(const wchar_t* w) {
    if (!w || !*w) return {};
    const int len = int(wcslen(w));
    const int n = WideCharToMultiByte(CP_UTF8, 0, w, len, nullptr, 0, nullptr, nullptr);
    std::string s(size_t(n > 0 ? n : 0), '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w, len, s.data(), n, nullptr, nullptr);
    return s;
}

std::string lower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = char(c - 'A' + 'a');
    return s;
}

constexpr wchar_t kServiceType[] = L"_ssh._tcp.local";

}  // namespace

std::string bonjour_instance_label(const std::string& full_name) {
    // Cut the service type off the end ("<instance>._ssh._tcp.local[.]"), then undo DNS-SD escaping:
    // "\DDD" is a decimal byte, "\X" a literal X (a dot inside the instance name is sent as "\.").
    std::string name = full_name;
    const size_t cut = lower(name).rfind("._ssh._tcp");
    if (cut != std::string::npos) name.resize(cut);
    std::string out;
    for (size_t i = 0; i < name.size(); ++i) {
        if (name[i] != '\\' || i + 1 >= name.size()) { out += name[i]; continue; }
        if (i + 3 < name.size() && isdigit(static_cast<unsigned char>(name[i + 1])) &&
            isdigit(static_cast<unsigned char>(name[i + 2])) && isdigit(static_cast<unsigned char>(name[i + 3]))) {
            const int v = (name[i + 1] - '0') * 100 + (name[i + 2] - '0') * 10 + (name[i + 3] - '0');
            if (v < 256) { out += char(v); i += 3; continue; }
        }
        out += name[i + 1];
        ++i;
    }
    return out;
}

// DNS-SD calls back on its own threads, and Windows does not promise that no callback is still on its
// way once DnsServiceBrowseCancel returns. So the state the callbacks point at is never freed: the
// browser marks it closed and leaves it behind (one small block per setup window opened).
struct MacBrowserState {
    struct Resolve {
        MacBrowserState* owner = nullptr;
        std::wstring query;                 // full instance name; DnsServiceResolve keeps a pointer to it
        DNS_SERVICE_CANCEL cancel{};
    };

    std::function<void()> on_change;
    mutable std::mutex mu;
    bool closed = false;
    DNS_SERVICE_CANCEL browse_cancel{};
    std::vector<std::unique_ptr<Resolve>> resolves;          // kept for the state's lifetime (see above)
    std::vector<std::wstring> seen;                           // instances announced and not withdrawn
    std::vector<std::pair<std::wstring, DiscoveredMac>> macs; // resolved instances

    void start_resolve(const std::wstring& instance);         // caller holds `mu`
};

namespace {

void notify(MacBrowserState* st) {
    std::function<void()> cb;
    {
        std::lock_guard<std::mutex> lk(st->mu);
        if (st->closed) return;
        cb = st->on_change;
    }
    if (cb) cb();
}

VOID WINAPI on_resolved(DWORD status, PVOID ctx, PDNS_SERVICE_INSTANCE inst) {
    auto* r = static_cast<MacBrowserState::Resolve*>(ctx);
    MacBrowserState* st = r->owner;
    bool changed = false;
    if (status == ERROR_SUCCESS && inst) {
        DiscoveredMac m;
        m.name = bonjour_instance_label(narrow(inst->pszInstanceName ? inst->pszInstanceName : r->query.c_str()));
        m.host = narrow(inst->pszHostName);
        while (!m.host.empty() && m.host.back() == '.') m.host.pop_back();
        if (m.host.empty() && inst->ip4Address) {
            const BYTE* b = reinterpret_cast<const BYTE*>(inst->ip4Address);
            m.host = std::to_string(b[0]) + "." + std::to_string(b[1]) + "." + std::to_string(b[2]) + "." + std::to_string(b[3]);
        }
        m.port = inst->wPort ? inst->wPort : 22;
        if (m.name.empty()) m.name = m.host;
        if (!m.host.empty()) {
            std::lock_guard<std::mutex> lk(st->mu);
            const bool still_there = std::find(st->seen.begin(), st->seen.end(), r->query) != st->seen.end();
            if (!st->closed && still_there) {
                auto it = std::find_if(st->macs.begin(), st->macs.end(), [&](const auto& p) { return p.first == r->query; });
                if (it == st->macs.end()) st->macs.emplace_back(r->query, m);
                else it->second = m;
                changed = true;
            }
        }
    } else {
        // Not resolvable right now: forget it, so the next announcement of the same Mac tries again.
        std::lock_guard<std::mutex> lk(st->mu);
        st->seen.erase(std::remove(st->seen.begin(), st->seen.end(), r->query), st->seen.end());
    }
    if (inst) dnssd().free_instance(inst);
    if (changed) notify(st);
}

VOID WINAPI on_browse(DWORD status, PVOID ctx, PDNS_RECORD records) {
    auto* st = static_cast<MacBrowserState*>(ctx);
    bool changed = false;
    if (status == ERROR_SUCCESS) {
        std::lock_guard<std::mutex> lk(st->mu);
        for (PDNS_RECORD r = records; r && !st->closed; r = r->pNext) {
            if (r->wType != DNS_TYPE_PTR || !r->Data.PTR.pNameHost) continue;
            const std::wstring instance = r->Data.PTR.pNameHost;
            const bool known = std::find(st->seen.begin(), st->seen.end(), instance) != st->seen.end();
            if (r->dwTtl == 0) {   // goodbye packet: Remote Login turned off, or the Mac left the network
                st->seen.erase(std::remove(st->seen.begin(), st->seen.end(), instance), st->seen.end());
                const size_t before = st->macs.size();
                st->macs.erase(std::remove_if(st->macs.begin(), st->macs.end(), [&](const auto& p) { return p.first == instance; }),
                               st->macs.end());
                changed = changed || st->macs.size() != before;
            } else if (!known) {
                st->seen.push_back(instance);
                st->start_resolve(instance);
            }
        }
    }
    if (records) dnssd().dns_free(records, DnsFreeRecordList);
    if (changed) notify(st);
}

}  // namespace

void MacBrowserState::start_resolve(const std::wstring& instance) {
    auto r = std::make_unique<Resolve>();
    r->owner = this;
    r->query = instance;
    DNS_SERVICE_RESOLVE_REQUEST req{};
    req.Version = DNS_QUERY_REQUEST_VERSION1;
    req.InterfaceIndex = 0;
    req.QueryName = r->query.data();
    req.pResolveCompletionCallback = on_resolved;
    req.pQueryContext = r.get();
    Resolve* raw = r.get();
    resolves.push_back(std::move(r));
    if (dnssd().resolve(&req, &raw->cancel) != DNS_REQUEST_PENDING)
        seen.erase(std::remove(seen.begin(), seen.end(), instance), seen.end());
}

MacBrowser::MacBrowser(std::function<void()> on_change) : state_(new MacBrowserState) {
    state_->on_change = std::move(on_change);
    if (!dnssd().ok()) return;
    DNS_SERVICE_BROWSE_REQUEST req{};
    req.Version = DNS_QUERY_REQUEST_VERSION1;
    req.InterfaceIndex = 0;
    req.QueryName = kServiceType;
    req.pBrowseCallback = on_browse;
    req.pQueryContext = state_;
    started_ = dnssd().browse(&req, &state_->browse_cancel) == DNS_REQUEST_PENDING;
}

MacBrowser::~MacBrowser() {
    {
        std::lock_guard<std::mutex> lk(state_->mu);
        state_->closed = true;
    }
    if (started_) dnssd().browse_cancel(&state_->browse_cancel);
    // state_ stays allocated on purpose: a resolve or browse callback may still be in flight.
}

std::vector<DiscoveredMac> MacBrowser::snapshot() const {
    std::vector<DiscoveredMac> out;
    {
        std::lock_guard<std::mutex> lk(state_->mu);
        for (const auto& p : state_->macs) out.push_back(p.second);
    }
    std::sort(out.begin(), out.end(), [](const DiscoveredMac& a, const DiscoveredMac& b) { return lower(a.name) < lower(b.name); });
    return out;
}

}  // namespace scshr::app
