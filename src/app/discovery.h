#pragma once
// Finds Macs on the local network that have Remote Login (SSH) turned on. macOS announces an
// "_ssh._tcp" service over Bonjour (multicast DNS) while Remote Login is on, so every entry here is a
// Mac the setup wizard can sign in to. Uses the DNS-SD functions built into Windows (dnsapi.dll:
// DnsServiceBrowse / DnsServiceResolve), loaded at run time: where they are missing, available() is
// false and the launcher asks for an address instead.
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace scshr::app {

struct DiscoveredMac {
    std::string name;      // Bonjour instance name, e.g. "Studio Mac"
    std::string host;      // e.g. "Studio-Mac.local" (no trailing dot); the IPv4 address if no name came back
    uint16_t port = 22;    // SSH port the Mac announced
};

struct MacBrowserState;

class MacBrowser {
public:
    // `on_change` runs on a DNS-SD worker thread whenever the list changes: post to the UI thread from it.
    explicit MacBrowser(std::function<void()> on_change);
    ~MacBrowser();
    MacBrowser(const MacBrowser&) = delete;
    MacBrowser& operator=(const MacBrowser&) = delete;

    bool available() const { return started_; }
    std::vector<DiscoveredMac> snapshot() const;   // sorted by name

private:
    MacBrowserState* state_;   // intentionally never freed (see discovery.cpp)
    bool started_ = false;
};

// Pure (unit-tested): "Studio\032Mac._ssh._tcp.local" → "Studio Mac" (DNS-SD escapes undone).
std::string bonjour_instance_label(const std::string& full_name);

}  // namespace scshr::app
