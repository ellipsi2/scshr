#pragma once
// scshr keeps text as UTF-8 in std::string. Every scshr executable runs with the UTF-8 active code page (its
// manifest), so the ...A Windows functions take that text as it is. These two convert only at the few Windows
// functions that take UTF-16 alone.
#include <windows.h>

#include <string>
#include <string_view>

namespace scshr {

using Utf16 = std::basic_string<WCHAR>;

inline Utf16 to_utf16(std::string_view s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    Utf16 w(size_t(n > 0 ? n : 0), WCHAR(0));
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), w.data(), n);
    return w;
}

// n < 0: up to the terminating zero.
inline std::string from_utf16(const WCHAR* w, int n = -1) {
    if (!w || n == 0 || (n < 0 && !*w)) return {};
    const int len = WideCharToMultiByte(CP_UTF8, 0, w, n, nullptr, 0, nullptr, nullptr);
    std::string s(size_t(len > 0 ? len : 0), '\0');
    if (len > 0) WideCharToMultiByte(CP_UTF8, 0, w, n, s.data(), len, nullptr, nullptr);
    if (n < 0 && !s.empty() && s.back() == '\0') s.pop_back();
    return s;
}

}  // namespace scshr
