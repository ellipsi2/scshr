#include "app/app.h"
#include "common/utf8.h"

namespace scshr::app {

std::optional<std::string> clipboard_read_text() {
    if (!IsClipboardFormatAvailable(CF_UNICODETEXT)) return std::string();
    if (!OpenClipboard(nullptr)) return std::nullopt;
    std::optional<std::string> out;
    if (HANDLE h = GetClipboardData(CF_UNICODETEXT)) { if (auto* w = static_cast<const WCHAR*>(GlobalLock(h))) { out = from_utf16(w); GlobalUnlock(h); } }
    CloseClipboard();
    return out;
}

bool clipboard_write_text(const std::string& utf8) {
    // CRLF for Windows consumers (the reference relies on pyperclip which does the same on Windows).
    std::string crlf; for (size_t i = 0; i < utf8.size(); ++i) { if (utf8[i] == '\n' && (i == 0 || utf8[i - 1] != '\r')) crlf.push_back('\r'); crlf.push_back(utf8[i]); }
    const Utf16 w = to_utf16(crlf);
    if (!OpenClipboard(nullptr)) return false;
    EmptyClipboard();
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, (w.size() + 1) * sizeof(WCHAR));
    if (!h) { CloseClipboard(); return false; }
    std::memcpy(GlobalLock(h), w.c_str(), (w.size() + 1) * sizeof(WCHAR));
    GlobalUnlock(h);
    SetClipboardData(CF_UNICODETEXT, h);
    CloseClipboard();
    return true;
}

}  // namespace scshr::app
