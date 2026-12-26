// Launcher GUI: pure Win32 + comctl32 v6, dialog templates from scshr.rc.
//
//   run_gui() → (not paired) setup → session → home     (paired) [auto-connect →] home ⇄ session
//
// Setup asks for the Mac (found over Bonjour, or typed) and one administrator account. With "Also use
// this account to connect" ticked, the same password is kept in Credential Manager and the session
// opens as soon as setup has finished; from then on Connect needs no typing, and the desktop shortcut
// (`scshr --connect`) or "Connect as soon as scshr opens" skip the home window altogether.
//
// Long-running work (setup over SSH, link checks) runs on a worker thread; the worker never touches a
// window handle, it posts WM_APP messages and the dialog thread does the UI. Workers hold a reference
// to their context, so a dialog may end while a link check is still running (the process exits without
// waiting for it); the setup window itself refuses to close while a setup run is in progress.
#include "app/gui.h"
#include "common/log.h"

#include "app/discovery.h"
#include "app/i18n.h"
#include "app/resource.h"
#include "app/settings.h"
#include "app/setup.h"
#include "app/ssh_client.h"
#include "app/viewer.h"
#include "common/utf8.h"

#include <commctrl.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace scshr::app {
namespace {

HINSTANCE g_instance = nullptr;

constexpr UINT WM_SETUP_STEP = WM_APP + 1;   // wParam = MAKEWPARAM(step, total), lParam = new std::string*
constexpr UINT WM_SETUP_LOG  = WM_APP + 2;   // lParam = new std::string*
constexpr UINT WM_SETUP_DONE = WM_APP + 3;
constexpr UINT WM_LINK_DONE  = WM_APP + 4;
constexpr UINT WM_UNPAIR_DONE = WM_APP + 5;
constexpr UINT WM_MACS_CHANGED = WM_APP + 6;  // the Bonjour list changed
constexpr UINT WM_REFONT = WM_APP + 7;        // after a DPI change: rebuild the dialog's own fonts

constexpr UINT_PTR kCountdownTimer = 1;       // setup done page: the session opens by itself
constexpr UINT_PTR kSearchTimer = 2;          // setup: stop saying "Looking for Macs..."
constexpr int kCountdownSeconds = 5;
constexpr int kSearchMs = 6000;
constexpr int kReconnectAttempts = 5;

const COLORREF kGrey = RGB(96, 96, 96);
const COLORREF kGreen = RGB(16, 124, 16);
const COLORREF kAmber = RGB(157, 93, 0);
const COLORREF kRed = RGB(176, 32, 32);
const COLORREF kAccent = RGB(0, 103, 192);

std::string dlg_text(HWND dlg, int id) {
    const int n = GetWindowTextLengthA(GetDlgItem(dlg, id));
    std::string w(size_t(n) + 1, '\0');
    GetDlgItemTextA(dlg, id, w.data(), n + 1);
    w.resize(size_t(n));
    return w;
}
void set_text(HWND dlg, int id, const std::string& s) { SetDlgItemTextA(dlg, id, s.c_str()); }
bool checked(HWND dlg, int id) { return IsDlgButtonChecked(dlg, id) == BST_CHECKED; }
void check(HWND dlg, int id, bool on) { CheckDlgButton(dlg, id, on ? BST_CHECKED : BST_UNCHECKED); }

void show(HWND dlg, std::initializer_list<int> ids, bool on) {
    for (int id : ids) ShowWindow(GetDlgItem(dlg, id), on ? SW_SHOW : SW_HIDE);
}
void enable(HWND dlg, std::initializer_list<int> ids, bool on) {
    for (int id : ids) EnableWindow(GetDlgItem(dlg, id), on);
}
// Moves a control to a rectangle given in dialog units, so layouts follow the dialog font and DPI.
void place(HWND dlg, int id, int x, int y, int w, int h) {
    RECT r{x, y, x + w, y + h};
    MapDialogRect(dlg, &r);
    SetWindowPos(GetDlgItem(dlg, id), nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
}
RECT dlu_rect(HWND dlg, int x, int y, int w, int h) {
    RECT r{x, y, x + w, y + h};
    MapDialogRect(dlg, &r);
    return r;
}

void append_log(HWND dlg, const std::string& line) {
    HWND e = GetDlgItem(dlg, IDC_SETUP_LOG);
    const int len = GetWindowTextLengthA(e);
    SendMessageA(e, EM_SETSEL, WPARAM(len), LPARAM(len));
    const std::string t = line + "\r\n";
    SendMessageA(e, EM_REPLACESEL, FALSE, LPARAM(t.c_str()));
    SendMessageA(e, EM_SCROLLCARET, 0, 0);
}

void apply_icon(HWND dlg) {
    if (HICON big = LoadIconA(g_instance, MAKEINTRESOURCEA(IDI_APP))) {
        SendMessageA(dlg, WM_SETICON, ICON_BIG, LPARAM(big));
        SendMessageA(dlg, WM_SETICON, ICON_SMALL, LPARAM(big));
    }
}

// Heading fonts derived from the dialog's own font (which Windows scales with the monitor's DPI).
struct DialogFonts {
    HFONT title = nullptr, bold = nullptr;
    void make(HWND dlg, double title_scale) {
        release();
        HFONT base = HFONT(SendMessageA(dlg, WM_GETFONT, 0, 0));
        LOGFONTA lf{};
        if (!base || !GetObjectA(base, sizeof lf, &lf)) return;
        LOGFONTA t = lf;
        t.lfHeight = LONG(std::lround(double(lf.lfHeight) * title_scale));
        t.lfWeight = FW_SEMIBOLD;
        title = CreateFontIndirectA(&t);
        LOGFONTA b = lf;
        b.lfWeight = FW_SEMIBOLD;
        bold = CreateFontIndirectA(&b);
    }
    void release() {
        if (title) DeleteObject(title);
        if (bold) DeleteObject(bold);
        title = bold = nullptr;
    }
    ~DialogFonts() { release(); }
};
void set_font(HWND dlg, int id, HFONT f) { if (f) SendMessageA(GetDlgItem(dlg, id), WM_SETFONT, WPARAM(f), TRUE); }

std::string trim_copy(const std::string& s) {
    const size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    return s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

std::string mac_label_of(const Settings& s) { return s.mac_label.empty() ? s.ssh_host : s.mac_label; }
std::string screen_user_of(const Settings& s) { return s.screen_user.empty() ? s.ssh_user : s.screen_user; }

// ── desktop shortcut (`scshr --connect`) ──────────────────────────────────
std::string exe_path() {
    std::string p(32768, '\0');
    const DWORD n = GetModuleFileNameA(nullptr, p.data(), DWORD(p.size()));
    p.resize(n);
    return p;
}

// Creates "<Desktop>\<label>.lnk". Returns the path, or "" (with `error` set) when it could not be made.
std::string make_desktop_shortcut(const std::string& label, std::string& error) {
    PWSTR desk = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &desk))) { error = tr("the desktop folder was not found"); return {}; }
    const std::string desktop = from_utf16(desk);
    CoTaskMemFree(desk);
    std::string name = label;
    for (char& c : name) if (std::strchr("\\/:*?\"<>|", c) || static_cast<unsigned char>(c) < 32) c = '-';
    while (!name.empty() && (name.back() == '.' || name.back() == ' ')) name.pop_back();
    if (name.empty()) name = "Mac";
    const std::string path = desktop + "\\" + name + ".lnk";

    const std::string exe = exe_path();
    const std::string dir = exe.substr(0, exe.find_last_of('\\'));
    IShellLinkA* link = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)))) { error = tr("Windows would not create a shortcut"); return {}; }
    link->SetPath(exe.c_str());
    link->SetArguments("--connect");
    link->SetWorkingDirectory(dir.c_str());
    link->SetIconLocation(exe.c_str(), 0);
    link->SetDescription(trf("Open {0} with scshr", {label}).c_str());
    IPersistFile* file = nullptr;
    HRESULT hr = link->QueryInterface(IID_PPV_ARGS(&file));
    if (SUCCEEDED(hr)) { hr = file->Save(to_utf16(path).c_str(), TRUE); file->Release(); }
    link->Release();
    if (FAILED(hr)) { error = tr("the shortcut could not be saved on the desktop"); return {}; }
    return path;
}

bool shortcut_exists(const Settings& s) {
    return !s.desktop_shortcut.empty() && GetFileAttributesA(s.desktop_shortcut.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// ── a session from the launcher ──────────────────────────────────────────
// Hides `owner` (if any) while the session window is up. The session window reconnects by itself when
// the link drops; it only returns ConnectionLost when the user gave up on that (Disconnect).
ViewerExit run_session(HWND owner, const Settings& s, const std::string& user, const std::string& password) {
    ViewerOptions o;
    o.user = user;
    o.password = password;
    o.audio = s.audio;
    o.display = s.display;
    o.alt_session = s.separate_session;    // own virtual session (default) …
    o.share_console = !o.alt_session;      // … or the console user's screen after they click Allow
    o.title_label = mac_label_of(s);
    o.direct = false;
    o.host.clear();
    o.reconnect_attempts = kReconnectAttempts;

    if (owner) ShowWindow(owner, SW_HIDE);
    const ViewerResult r = run_viewer(o);
    if (r.exit == ViewerExit::ConnectFailed || r.exit == ViewerExit::Error)
        gui_message("scshr", r.error.empty() ? std::string(tr("The session could not be started.")) : r.error, true);
    if (owner) {
        ShowWindow(owner, SW_SHOW);
        SetForegroundWindow(owner);
    }
    return r.exit;
}

// ── options ───────────────────────────────────────────────────────────────
struct OptionsCtx { Settings* settings; };

struct LanguageChoice { const char* value; const char* name; };
const LanguageChoice kLanguageChoices[] = {
    {"auto", "Automatic (Windows language)"},
    {"en", "English"},
    {"ko", "한국어"},
    {"ja", "日本語"},
};

INT_PTR CALLBACK options_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp) {
    auto* ctx = reinterpret_cast<OptionsCtx*>(GetWindowLongPtrA(dlg, DWLP_USER));
    switch (msg) {
    case WM_INITDIALOG: {
        SetWindowLongPtrA(dlg, DWLP_USER, LONG_PTR(lp));
        ctx = reinterpret_cast<OptionsCtx*>(lp);
        apply_icon(dlg);
        localize_dialog(dlg);
        CheckDlgButton(dlg, IDC_OPT_AUDIO, ctx->settings->audio ? BST_CHECKED : BST_UNCHECKED);
        CheckRadioButton(dlg, IDC_OPT_SEPARATE, IDC_OPT_SHARED, ctx->settings->separate_session ? IDC_OPT_SEPARATE : IDC_OPT_SHARED);
        HWND cb = GetDlgItem(dlg, IDC_OPT_DISPLAY);
        SendMessageA(cb, CB_ADDSTRING, 0, LPARAM(tr("All monitors, one window each")));
        SendMessageA(cb, CB_ADDSTRING, 0, LPARAM(tr("Everything in one window")));
        for (int i = 1; i <= 4; ++i) SendMessageA(cb, CB_ADDSTRING, 0, LPARAM(trf("Monitor {0}", {std::to_string(i)}).c_str()));
        int sel = 0;
        if (ctx->settings->display == "combined") sel = 1;
        else if (ctx->settings->display != "all") sel = std::min(5, std::max(1, atoi(ctx->settings->display.c_str()) + 1));
        SendMessageA(cb, CB_SETCURSEL, WPARAM(sel), 0);
        // Each language is listed in its own script, so it can be found whatever the window is showing.
        HWND lang = GetDlgItem(dlg, IDC_OPT_LANGUAGE);
        int lang_sel = 0;
        for (size_t i = 0; i < std::size(kLanguageChoices); ++i) {
            SendMessageA(lang, CB_ADDSTRING, 0, LPARAM(i == 0 ? tr(kLanguageChoices[i].name) : kLanguageChoices[i].name));
            if (ctx->settings->language == kLanguageChoices[i].value) lang_sel = int(i);
        }
        SendMessageA(lang, CB_SETCURSEL, WPARAM(lang_sel), 0);
        return TRUE;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            ctx->settings->audio = IsDlgButtonChecked(dlg, IDC_OPT_AUDIO) == BST_CHECKED;
            ctx->settings->separate_session = IsDlgButtonChecked(dlg, IDC_OPT_SEPARATE) == BST_CHECKED;
            const int sel = int(SendDlgItemMessageA(dlg, IDC_OPT_DISPLAY, CB_GETCURSEL, 0, 0));
            ctx->settings->display = sel <= 0 ? "all" : sel == 1 ? "combined" : std::to_string(sel - 1);
            const int lang_sel = int(SendDlgItemMessageA(dlg, IDC_OPT_LANGUAGE, CB_GETCURSEL, 0, 0));
            if (lang_sel >= 0 && size_t(lang_sel) < std::size(kLanguageChoices))
                ctx->settings->language = kLanguageChoices[lang_sel].value;
            EndDialog(dlg, IDOK);
            return TRUE;
        }
        if (LOWORD(wp) == IDCANCEL) { EndDialog(dlg, IDCANCEL); return TRUE; }
        break;
    default: break;
    }
    return FALSE;
}

// ── password prompt ───────────────────────────────────────────────────────
struct PasswordCtx { std::string prompt; std::string password; };

INT_PTR CALLBACK password_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp) {
    auto* ctx = reinterpret_cast<PasswordCtx*>(GetWindowLongPtrA(dlg, DWLP_USER));
    switch (msg) {
    case WM_INITDIALOG:
        SetWindowLongPtrA(dlg, DWLP_USER, LONG_PTR(lp));
        ctx = reinterpret_cast<PasswordCtx*>(lp);
        apply_icon(dlg);
        localize_dialog(dlg);
        set_text(dlg, IDC_PWD_TEXT, ctx->prompt);
        SetFocus(GetDlgItem(dlg, IDC_PWD_EDIT));
        return FALSE;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) { ctx->password = dlg_text(dlg, IDC_PWD_EDIT); EndDialog(dlg, IDOK); return TRUE; }
        if (LOWORD(wp) == IDCANCEL) { EndDialog(dlg, IDCANCEL); return TRUE; }
        break;
    default: break;
    }
    return FALSE;
}

// ── setup ─────────────────────────────────────────────────────────────────
enum class SetupPage { Find, Running, Done, Failed };

struct SetupResult {
    bool paired = false;        // a usable pairing is on disk: go on to the home window
    bool connect_now = false;   // open the session straight away with `user` / `password`
    std::string user, password;
};

struct SetupCtx {
    std::shared_ptr<SetupCtx> self;          // captured by the worker so a detached worker never dangles
    const Settings* previous = nullptr;      // prefill + previously pinned host key (may be null)
    std::thread worker;
    std::atomic<bool> cancel{false};
    SetupPage page = SetupPage::Find;
    bool running = false;
    bool advanced = false, typed_address = false, details = false, searching = true;
    bool reuse = false;                      // "Also use this account to connect" was ticked when setup started
    bool close_is_ok = false;                // setup failed late, but the pairing is on disk
    int total_steps = 8, countdown = 0;
    std::string label;                       // what the pages call the Mac
    SetupRequest req;
    SetupOutcome outcome;
    std::unique_ptr<MacBrowser> browser;
    std::vector<DiscoveredMac> macs;         // what the list shows, row for row
    DialogFonts fonts;
    SetupResult result;
};

const int kFindControls[] = {IDC_SETUP_SUBTITLE, IDC_SETUP_LIST, IDC_SETUP_LIST_EMPTY, IDC_SETUP_ADDR_LINK,
                             IDC_SETUP_HOST_LBL, IDC_SETUP_HOST, IDC_SETUP_USER_LBL, IDC_SETUP_USER,
                             IDC_SETUP_PASS_LBL, IDC_SETUP_PASS, IDC_SETUP_REUSE, IDC_SETUP_SSH_PORT_LBL,
                             IDC_SETUP_SSH_PORT, IDC_SETUP_PORT_LBL, IDC_SETUP_PORT, IDC_SETUP_ENDPOINT_LBL,
                             IDC_SETUP_ENDPOINT, IDC_SETUP_FOOT, IDC_SETUP_ADVANCED};
const int kStatusControls[] = {IDC_SETUP_STATUS, IDC_SETUP_PROGRESS, IDC_SETUP_DETAILS_LINK, IDC_SETUP_WARN,
                               IDC_SETUP_NEXT_GROUP, IDC_SETUP_SHORTCUT, IDC_SETUP_AUTOCONNECT,
                               IDC_SETUP_OPENING, IDC_SETUP_LOG};

int setup_selected(HWND dlg, const SetupCtx& ctx) {
    const int i = int(SendDlgItemMessageA(dlg, IDC_SETUP_LIST, LB_GETCURSEL, 0, 0));
    return i >= 0 && i < int(ctx.macs.size()) ? i : -1;
}

std::string setup_empty_text(const SetupCtx& ctx) {
    if (!ctx.browser || !ctx.browser->available())
        return tr("This PC cannot look for Macs by itself. Enter the Mac's address instead.");
    if (ctx.searching) return tr("Looking for Macs...");
    return tr("No Mac with Remote Login turned on answered.\r\nTurn it on in System Settings > General > Sharing, or enter the address.");
}

// Footer: the main button on the right, the other one to its left; a null text hides that button.
void setup_buttons(HWND dlg, const char* ok_text, const char* cancel_text) {
    show(dlg, {IDOK}, ok_text != nullptr);
    if (ok_text) { SetDlgItemTextA(dlg, IDOK, tr(ok_text)); place(dlg, IDOK, 212, 276, 94, 16); }
    show(dlg, {IDCANCEL}, cancel_text != nullptr);
    if (cancel_text) {
        SetDlgItemTextA(dlg, IDCANCEL, tr(cancel_text));
        if (ok_text) place(dlg, IDCANCEL, 116, 276, 90, 16);
        else place(dlg, IDCANCEL, 212, 276, 94, 16);
    }
    // Enter presses whichever button is showing on the right.
    SendMessageA(dlg, DM_SETDEFID, ok_text ? IDOK : IDCANCEL, 0);
}

void setup_layout(HWND dlg, SetupCtx& ctx) {
    for (int id : kFindControls) ShowWindow(GetDlgItem(dlg, id), SW_HIDE);
    for (int id : kStatusControls) ShowWindow(GetDlgItem(dlg, id), SW_HIDE);
    SetDlgItemTextA(dlg, IDC_SETUP_DETAILS_LINK, tr(ctx.details ? "<a>Hide details</a>" : "<a>Show details</a>"));
    const std::string label = ctx.label;

    switch (ctx.page) {
    case SetupPage::Find: {
        set_text(dlg, IDC_SETUP_TITLE, tr("Choose your Mac"));
        const bool have_list = !ctx.macs.empty();
        show(dlg, {IDC_SETUP_SUBTITLE, IDC_SETUP_USER_LBL, IDC_SETUP_USER, IDC_SETUP_PASS_LBL, IDC_SETUP_PASS,
                   IDC_SETUP_REUSE, IDC_SETUP_FOOT, IDC_SETUP_ADVANCED}, true);
        show(dlg, {IDC_SETUP_LIST}, have_list);
        set_text(dlg, IDC_SETUP_LIST_EMPTY, setup_empty_text(ctx));
        show(dlg, {IDC_SETUP_LIST_EMPTY}, !have_list);
        show(dlg, {IDC_SETUP_ADDR_LINK}, !ctx.typed_address);
        show(dlg, {IDC_SETUP_HOST_LBL, IDC_SETUP_HOST}, ctx.typed_address);
        place(dlg, IDC_SETUP_HOST_LBL, 14, 124, 292, 8);
        place(dlg, IDC_SETUP_HOST, 14, 134, 292, 14);
        show(dlg, {IDC_SETUP_SSH_PORT_LBL, IDC_SETUP_SSH_PORT, IDC_SETUP_PORT_LBL, IDC_SETUP_PORT,
                   IDC_SETUP_ENDPOINT_LBL, IDC_SETUP_ENDPOINT}, ctx.advanced);
        SetDlgItemTextA(dlg, IDC_SETUP_ADVANCED, tr(ctx.advanced ? "<a>Hide advanced</a>" : "<a>Advanced</a>"));
        const int sel = setup_selected(dlg, ctx);
        set_text(dlg, IDC_SETUP_USER_LBL, sel >= 0 ? trf("Your account on {0}", {ctx.macs[size_t(sel)].name})
                                                    : std::string(tr("Your account on the Mac")));
        setup_buttons(dlg, "Set up and connect", nullptr);
        break;
    }
    case SetupPage::Running:
        set_text(dlg, IDC_SETUP_TITLE, trf("Setting up {0}", {label}));
        place(dlg, IDC_SETUP_STATUS, 14, 30, 292, 10);
        place(dlg, IDC_SETUP_DETAILS_LINK, 14, 62, 120, 10);
        place(dlg, IDC_SETUP_LOG, 14, 78, 292, 180);
        show(dlg, {IDC_SETUP_STATUS, IDC_SETUP_PROGRESS, IDC_SETUP_DETAILS_LINK}, true);
        show(dlg, {IDC_SETUP_LOG}, ctx.details);
        setup_buttons(dlg, nullptr, "Cancel");
        break;
    case SetupPage::Done: {
        set_text(dlg, IDC_SETUP_TITLE, trf("{0} is set up", {label}));
        int y = 30;
        place(dlg, IDC_SETUP_STATUS, 14, y, 292, 10);
        y += 12;
        place(dlg, IDC_SETUP_DETAILS_LINK, 14, y, 120, 10);
        y += 16;
        const bool warn = !ctx.outcome.warnings.empty();
        if (warn) {
            const int h = std::min(40, 10 * int(ctx.outcome.warnings.size()) + 10);
            place(dlg, IDC_SETUP_WARN, 14, y, 292, h);
            y += h + 6;
        }
        place(dlg, IDC_SETUP_NEXT_GROUP, 14, y, 292, 46);
        place(dlg, IDC_SETUP_SHORTCUT, 24, y + 14, 276, 10);
        place(dlg, IDC_SETUP_AUTOCONNECT, 24, y + 28, 276, 10);
        y += 54;
        place(dlg, IDC_SETUP_OPENING, 14, y, 292, 10);
        y += 16;
        place(dlg, IDC_SETUP_LOG, 14, y, 292, std::max(20, 258 - y));
        show(dlg, {IDC_SETUP_STATUS, IDC_SETUP_DETAILS_LINK, IDC_SETUP_NEXT_GROUP, IDC_SETUP_SHORTCUT,
                   IDC_SETUP_AUTOCONNECT, IDC_SETUP_OPENING}, true);
        show(dlg, {IDC_SETUP_WARN}, warn);
        show(dlg, {IDC_SETUP_LOG}, ctx.details);
        if (ctx.reuse) setup_buttons(dlg, "Connect now", "Don't connect now");
        else setup_buttons(dlg, "Continue", nullptr);
        break;
    }
    case SetupPage::Failed:
        set_text(dlg, IDC_SETUP_TITLE, ctx.outcome.headline.empty() ? std::string(tr("Setup did not finish")) : ctx.outcome.headline);
        place(dlg, IDC_SETUP_STATUS, 14, 30, 292, 42);
        place(dlg, IDC_SETUP_LOG, 14, 76, 292, 182);
        show(dlg, {IDC_SETUP_STATUS, IDC_SETUP_LOG}, true);
        setup_buttons(dlg, "Try again", ctx.close_is_ok ? "Close" : "Cancel");
        break;
    }
    InvalidateRect(dlg, nullptr, TRUE);
}

// Re-reads the Bonjour list into the list box, keeping the user's choice where it still exists.
void setup_refresh_list(HWND dlg, SetupCtx& ctx) {
    std::vector<DiscoveredMac> macs = ctx.browser ? ctx.browser->snapshot() : std::vector<DiscoveredMac>{};
    const int sel = setup_selected(dlg, ctx);
    const std::string keep = sel >= 0 ? ctx.macs[size_t(sel)].host : std::string();
    const bool had_none = ctx.macs.empty();
    ctx.macs = std::move(macs);
    HWND list = GetDlgItem(dlg, IDC_SETUP_LIST);
    SendMessageA(list, WM_SETREDRAW, FALSE, 0);
    SendMessageA(list, LB_RESETCONTENT, 0, 0);
    int pick = -1;
    for (size_t i = 0; i < ctx.macs.size(); ++i) {
        SendMessageA(list, LB_ADDSTRING, 0, LPARAM(ctx.macs[i].name.c_str()));
        if (!keep.empty() && _stricmp(ctx.macs[i].host.c_str(), keep.c_str()) == 0) pick = int(i);
    }
    // The first Mac that turns up is picked for the user, unless they are typing an address.
    if (pick < 0 && keep.empty() && had_none && !ctx.typed_address && !ctx.macs.empty()) pick = 0;
    SendMessageA(list, LB_SETCURSEL, WPARAM(pick), 0);
    SendMessageA(list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(list, nullptr, TRUE);
    if (ctx.page == SetupPage::Find) setup_layout(dlg, ctx);
}

// Reads a 1..65535 port from an edit control; returns 0 when the field is empty or out of range.
uint16_t dlg_port(HWND dlg, int id) {
    const long v = std::strtol(dlg_text(dlg, id).c_str(), nullptr, 10);
    return v > 0 && v < 65536 ? uint16_t(v) : 0;
}

void setup_start(HWND dlg, SetupCtx& ctx) {
    SetupRequest req;
    const int sel = setup_selected(dlg, ctx);
    if (ctx.typed_address) {
        req.ssh_host = dlg_text(dlg, IDC_SETUP_HOST);
        // Setting up the same Mac again keeps the name it was shown under.
        if (ctx.previous && !ctx.previous->mac_label.empty() &&
            _stricmp(trim_copy(req.ssh_host).c_str(), compose_ssh_host(ctx.previous->ssh_host, ctx.previous->ssh_port).c_str()) == 0)
            req.label = ctx.previous->mac_label;
    } else if (sel >= 0) {
        const DiscoveredMac& m = ctx.macs[size_t(sel)];
        req.ssh_host = compose_ssh_host(m.host, m.port);
        req.label = m.name;
    }
    req.ssh_user = dlg_text(dlg, IDC_SETUP_USER);
    req.password = dlg_text(dlg, IDC_SETUP_PASS);
    req.endpoint_override = ctx.advanced ? dlg_text(dlg, IDC_SETUP_ENDPOINT) : std::string();
    const uint16_t listen = ctx.advanced ? dlg_port(dlg, IDC_SETUP_PORT) : 0;
    req.listen_port = listen ? listen : 51820;
    if (ctx.previous) req.expected_hostkey = ctx.previous->ssh_hostkey_sha256;
    if (req.ssh_host.empty()) {
        gui_message(tr("Set up scshr"), tr("Choose your Mac in the list, or enter its address."), true);
        return;
    }
    if (req.ssh_user.empty() || req.password.empty()) {
        gui_message(tr("Set up scshr"), tr("Type the name and password of an administrator account on the Mac."), true);
        SetFocus(GetDlgItem(dlg, req.ssh_user.empty() ? IDC_SETUP_USER : IDC_SETUP_PASS));
        return;
    }
    // The SSH port lives in the Advanced section, but "host:port" in the address still works, so the
    // two must agree. run_setup() re-parses req.ssh_host; hand it the composed form.
    if (ctx.advanced) {
        std::string host;
        uint16_t typed_port = 22;
        if (!parse_ssh_host(req.ssh_host, host, typed_port)) {
            gui_message(tr("Set up scshr"), trf("\"{0}\" is not a valid Mac address.", {req.ssh_host}), true);
            return;
        }
        const uint16_t ssh_port = dlg_port(dlg, IDC_SETUP_SSH_PORT);
        if (!ssh_port) {
            gui_message(tr("Set up scshr"), tr("The SSH port must be a number from 1 to 65535 (22 is the usual one)."), true);
            return;
        }
        if (typed_port != 22 && ssh_port != 22 && typed_port != ssh_port) {
            gui_message(tr("Set up scshr"),
                        trf("The Mac address says port {0} but the SSH port field says {1}. Use one or the other.",
                            {std::to_string(typed_port), std::to_string(ssh_port)}), true);
            return;
        }
        req.ssh_host = compose_ssh_host(host, ssh_port != 22 ? ssh_port : typed_port);
    }
    {
        std::string host;
        uint16_t port = 22;
        ctx.label = !req.label.empty() ? req.label : parse_ssh_host(req.ssh_host, host, port) ? host : req.ssh_host;
    }
    ctx.req = req;
    ctx.reuse = checked(dlg, IDC_SETUP_REUSE);
    ctx.cancel = false;
    ctx.running = true;
    ctx.outcome = SetupOutcome{};
    ctx.page = SetupPage::Running;
    SetDlgItemTextA(dlg, IDC_SETUP_LOG, "");
    set_text(dlg, IDC_SETUP_STATUS, tr("Connecting to the Mac..."));
    HWND bar = GetDlgItem(dlg, IDC_SETUP_PROGRESS);
    SendMessageA(bar, PBM_SETRANGE32, 0, ctx.total_steps);
    SendMessageA(bar, PBM_SETPOS, 0, 0);
    setup_layout(dlg, ctx);
    SetFocus(GetDlgItem(dlg, IDCANCEL));

    SetupProgress prog;
    prog.on_step = [dlg](int step, int total, const std::string& title) {
        PostMessageA(dlg, WM_SETUP_STEP, MAKEWPARAM(step, total), LPARAM(new std::string(title)));
    };
    prog.on_log = [dlg](const std::string& line) {
        PostMessageA(dlg, WM_SETUP_LOG, 0, LPARAM(new std::string(line)));
    };
    prog.cancelled = [&ctx] { return ctx.cancel.load(); };
    auto keep = ctx.self;
    ctx.worker = std::thread([dlg, keep, prog] {
        keep->outcome = run_setup(keep->req, prog);
        PostMessageA(dlg, WM_SETUP_DONE, 0, 0);   // harmless if the dialog is already gone
    });
}

void setup_show_opening(HWND dlg, SetupCtx& ctx) {
    std::string t;
    if (!ctx.reuse) t = trf("Next, sign in to {0}'s screen.", {ctx.label});
    else if (ctx.countdown > 0)
        t = trf("Opening {0}'s screen as {1} in {2} s...", {ctx.label, ctx.req.ssh_user, std::to_string(ctx.countdown)});
    else t = tr("Choose Connect now when you are ready.");
    set_text(dlg, IDC_SETUP_OPENING, t);
}

void setup_stop_countdown(HWND dlg, SetupCtx& ctx) {
    if (ctx.countdown <= 0) return;
    KillTimer(dlg, kCountdownTimer);
    ctx.countdown = 0;
    setup_show_opening(dlg, ctx);
}

void setup_finish(HWND dlg, SetupCtx& ctx) {
    if (ctx.worker.joinable()) ctx.worker.join();
    ctx.running = false;
    const SetupOutcome& o = ctx.outcome;
    if (!o.detail.empty()) { append_log(dlg, ""); append_log(dlg, o.detail); }
    for (const auto& w : o.warnings) append_log(dlg, "  \xE2\x80\xA2 " + w);

    if (o.ok) {
        // run_setup() has saved the pairing. Keep the setup account for connecting if the user asked to.
        if (ctx.reuse) {
            if (auto s = load_settings()) {
                s->screen_user = ctx.req.ssh_user;
                s->remember_password = credential_store(kScreenSharingCredential, ctx.req.ssh_user, ctx.req.password);
                try { save_settings(*s); } catch (const std::exception& e) { LOG_WARN("app", "saving settings failed: %s", e.what()); }
            }
        }
        ctx.page = SetupPage::Done;
        set_text(dlg, IDC_SETUP_STATUS, trf("All {0} steps done.", {std::to_string(ctx.total_steps)}));
        std::string warn;
        for (const auto& w : o.warnings) warn += (warn.empty() ? "" : "\r\n") + std::string("\xE2\x9A\xA0 ") + w;
        set_text(dlg, IDC_SETUP_WARN, warn);
        check(dlg, IDC_SETUP_SHORTCUT, true);
        check(dlg, IDC_SETUP_AUTOCONNECT, ctx.previous && ctx.previous->auto_connect);
        enable(dlg, {IDC_SETUP_AUTOCONNECT}, ctx.reuse);   // needs the saved password
        ctx.countdown = ctx.reuse ? kCountdownSeconds : 0;
        if (ctx.countdown > 0) SetTimer(dlg, kCountdownTimer, 1000, nullptr);
        setup_show_opening(dlg, ctx);
        setup_layout(dlg, ctx);
        SetFocus(GetDlgItem(dlg, IDOK));
        return;
    }

    // run_setup() saves the settings as soon as both halves are paired, so a late failure (port not
    // forwarded yet, Screen Sharing still off) leaves a usable pairing behind. Let the user go on to
    // the home window, whose status line spells out what is still missing.
    const auto saved = load_settings();
    ctx.close_is_ok = saved && saved->paired;
    ctx.page = SetupPage::Failed;
    ctx.details = true;
    std::string detail = o.detail;
    set_text(dlg, IDC_SETUP_STATUS, detail);
    setup_layout(dlg, ctx);
    SetFocus(GetDlgItem(dlg, IDOK));
}

// Leaves the done page: applies "Next time" and ends the dialog, opening the session if asked.
void setup_leave_done(HWND dlg, SetupCtx& ctx, bool connect) {
    KillTimer(dlg, kCountdownTimer);
    if (auto s = load_settings()) {
        if (checked(dlg, IDC_SETUP_SHORTCUT)) {
            std::string why;
            const std::string path = make_desktop_shortcut(ctx.label, why);
            if (!path.empty()) s->desktop_shortcut = path;
            else gui_message(tr("Set up scshr"), trf("The desktop shortcut could not be made: {0}.", {why}), true);
        }
        s->auto_connect = ctx.reuse && checked(dlg, IDC_SETUP_AUTOCONNECT);
        try { save_settings(*s); } catch (const std::exception& e) { LOG_WARN("app", "saving settings failed: %s", e.what()); }
    }
    ctx.result.paired = true;
    ctx.result.connect_now = connect && ctx.reuse;
    if (ctx.result.connect_now) {
        ctx.result.user = ctx.req.ssh_user;
        ctx.result.password = ctx.req.password;
    }
    EndDialog(dlg, IDOK);
}

void setup_draw_item(HWND dlg, SetupCtx* ctx, const DRAWITEMSTRUCT& d) {
    if (d.CtlID != IDC_SETUP_LIST || !ctx) return;
    HDC dc = d.hDC;
    RECT r = d.rcItem;
    const bool selected = (d.itemState & ODS_SELECTED) != 0;
    HBRUSH bg = CreateSolidBrush(selected ? RGB(229, 241, 251) : GetSysColor(COLOR_WINDOW));
    FillRect(dc, &r, bg);
    DeleteObject(bg);
    if (d.itemID == UINT(-1) || d.itemID >= ctx->macs.size()) return;
    const DiscoveredMac& m = ctx->macs[d.itemID];
    const UINT dpi = GetDpiForWindow(dlg);
    const int pad = MulDiv(12, int(dpi), 96);
    if (selected) {
        RECT bar{r.left, r.top + 2, r.left + MulDiv(3, int(dpi), 96), r.bottom - 2};
        HBRUSH accent = CreateSolidBrush(kAccent);
        FillRect(dc, &bar, accent);
        DeleteObject(accent);
    }
    SetBkMode(dc, TRANSPARENT);
    const int mid = (r.top + r.bottom) / 2;
    RECT top{r.left + pad, r.top, r.right - pad, mid + MulDiv(1, int(dpi), 96)};
    RECT bottom{r.left + pad, mid + MulDiv(1, int(dpi), 96), r.right - pad, r.bottom};
    HGDIOBJ old = SelectObject(dc, ctx->fonts.bold ? ctx->fonts.bold : HFONT(SendMessageA(dlg, WM_GETFONT, 0, 0)));
    SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
    const std::string name = m.name;
    DrawTextA(dc, name.c_str(), -1, &top, DT_SINGLELINE | DT_BOTTOM | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(dc, HFONT(SendMessageA(dlg, WM_GETFONT, 0, 0)));
    SetTextColor(dc, kGrey);
    const std::string host = m.port == 22 ? m.host : m.host + ":" + std::to_string(m.port);
    DrawTextA(dc, host.c_str(), -1, &bottom, DT_SINGLELINE | DT_TOP | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(dc, old);
    if (d.itemState & ODS_FOCUS) DrawFocusRect(dc, &r);
}

INT_PTR CALLBACK setup_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp) {
    auto* ctx = reinterpret_cast<SetupCtx*>(GetWindowLongPtrA(dlg, DWLP_USER));
    switch (msg) {
    case WM_MEASUREITEM: {   // arrives before WM_INITDIALOG: needs only the dialog font
        auto* m = reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
        if (m->CtlID != IDC_SETUP_LIST) break;
        m->itemHeight = UINT(dlu_rect(dlg, 0, 0, 0, 24).bottom);
        SetWindowLongPtrA(dlg, DWLP_MSGRESULT, TRUE);
        return TRUE;
    }
    case WM_DRAWITEM:
        setup_draw_item(dlg, ctx, *reinterpret_cast<DRAWITEMSTRUCT*>(lp));
        SetWindowLongPtrA(dlg, DWLP_MSGRESULT, TRUE);
        return TRUE;
    case WM_INITDIALOG: {
        SetWindowLongPtrA(dlg, DWLP_USER, LONG_PTR(lp));
        ctx = reinterpret_cast<SetupCtx*>(lp);
        apply_icon(dlg);
        localize_dialog(dlg);
        ctx->fonts.make(dlg, 1.6);
        set_font(dlg, IDC_SETUP_TITLE, ctx->fonts.title);
        SetDlgItemTextA(dlg, IDC_SETUP_SSH_PORT, "22");
        SetDlgItemTextA(dlg, IDC_SETUP_PORT, "51820");
        check(dlg, IDC_SETUP_REUSE, true);
        ctx->browser = std::make_unique<MacBrowser>([dlg] { PostMessageA(dlg, WM_MACS_CHANGED, 0, 0); });
        ctx->typed_address = !ctx->browser->available();
        if (ctx->previous) {
            // Setting up again: keep the address that worked (Bonjour may still list it), and the account.
            set_text(dlg, IDC_SETUP_HOST, compose_ssh_host(ctx->previous->ssh_host, ctx->previous->ssh_port));
            set_text(dlg, IDC_SETUP_USER, ctx->previous->ssh_user);
            ctx->typed_address = true;
            ctx->label = mac_label_of(*ctx->previous);
        }
        if (ctx->typed_address) ctx->searching = false;
        else SetTimer(dlg, kSearchTimer, kSearchMs, nullptr);
        setup_refresh_list(dlg, *ctx);
        setup_layout(dlg, *ctx);
        SetFocus(GetDlgItem(dlg, ctx->previous ? IDC_SETUP_PASS : ctx->typed_address ? IDC_SETUP_HOST : IDC_SETUP_USER));
        return FALSE;
    }
    case WM_DPICHANGED:
        PostMessageA(dlg, WM_REFONT, 0, 0);   // Windows rescales the dialog itself; our fonts follow after
        break;
    case WM_REFONT:
        if (!ctx) break;
        localize_dialog_font(dlg);
        ctx->fonts.make(dlg, 1.6);
        set_font(dlg, IDC_SETUP_TITLE, ctx->fonts.title);
        SendDlgItemMessageA(dlg, IDC_SETUP_LIST, LB_SETITEMHEIGHT, 0, LPARAM(dlu_rect(dlg, 0, 0, 0, 24).bottom));
        setup_layout(dlg, *ctx);
        return TRUE;
    case WM_MACS_CHANGED:
        if (ctx) setup_refresh_list(dlg, *ctx);
        return TRUE;
    case WM_TIMER:
        if (!ctx) break;
        if (wp == kSearchTimer) {
            KillTimer(dlg, kSearchTimer);
            ctx->searching = false;
            if (ctx->page == SetupPage::Find) setup_layout(dlg, *ctx);
        } else if (wp == kCountdownTimer && ctx->page == SetupPage::Done) {
            if (--ctx->countdown <= 0) { setup_leave_done(dlg, *ctx, true); return TRUE; }
            setup_show_opening(dlg, *ctx);
        }
        return TRUE;
    case WM_SETUP_STEP: {
        std::unique_ptr<std::string> title(reinterpret_cast<std::string*>(lp));
        const int step = int(LOWORD(wp)), total = int(HIWORD(wp));
        if (total > 0) ctx->total_steps = total;
        HWND bar = GetDlgItem(dlg, IDC_SETUP_PROGRESS);
        SendMessageA(bar, PBM_SETRANGE32, 0, LPARAM(ctx->total_steps));
        SendMessageA(bar, PBM_SETPOS, WPARAM(step), 0);
        if (title) {
            set_text(dlg, IDC_SETUP_STATUS, trf("Step {0} of {1}: {2}", {std::to_string(step), std::to_string(ctx->total_steps), *title}));
            append_log(dlg, "[" + std::to_string(step) + "/" + std::to_string(ctx->total_steps) + "] " + *title);
        }
        return TRUE;
    }
    case WM_SETUP_LOG: {
        std::unique_ptr<std::string> line(reinterpret_cast<std::string*>(lp));
        if (line) append_log(dlg, *line);
        return TRUE;
    }
    case WM_SETUP_DONE:
        setup_finish(dlg, *ctx);
        return TRUE;
    case WM_CTLCOLORSTATIC: {
        if (!ctx) break;
        const int id = GetDlgCtrlID(HWND(lp));
        COLORREF color = CLR_INVALID;
        if (id == IDC_SETUP_SUBTITLE || id == IDC_SETUP_LIST_EMPTY || id == IDC_SETUP_FOOT) color = kGrey;
        else if (id == IDC_SETUP_WARN) color = kAmber;
        else if (id == IDC_SETUP_TITLE && ctx->page == SetupPage::Failed) color = kRed;
        else if (id == IDC_SETUP_STATUS && ctx->page == SetupPage::Done) color = kGreen;
        if (color == CLR_INVALID) break;
        SetTextColor(HDC(wp), color);
        SetBkMode(HDC(wp), TRANSPARENT);
        return INT_PTR(GetSysColorBrush(COLOR_BTNFACE));
    }
    case WM_NOTIFY: {
        const auto* nm = reinterpret_cast<const NMHDR*>(lp);
        if (!ctx || (nm->code != NM_CLICK && nm->code != NM_RETURN)) break;
        switch (nm->idFrom) {
        case IDC_SETUP_ADDR_LINK:
            ctx->typed_address = true;
            SendDlgItemMessageA(dlg, IDC_SETUP_LIST, LB_SETCURSEL, WPARAM(-1), 0);
            setup_layout(dlg, *ctx);
            SetFocus(GetDlgItem(dlg, IDC_SETUP_HOST));
            return TRUE;
        case IDC_SETUP_ADVANCED:
            ctx->advanced = !ctx->advanced;
            setup_layout(dlg, *ctx);
            if (ctx->advanced) SetFocus(GetDlgItem(dlg, IDC_SETUP_SSH_PORT));
            return TRUE;
        case IDC_SETUP_DETAILS_LINK:
            setup_stop_countdown(dlg, *ctx);   // reading the log: do not open the session under them
            ctx->details = !ctx->details;
            setup_layout(dlg, *ctx);
            return TRUE;
        default: break;
        }
        break;
    }
    case WM_COMMAND:
        if (!ctx) break;
        switch (LOWORD(wp)) {
        case IDC_SETUP_LIST:
            if (HIWORD(wp) == LBN_SELCHANGE && setup_selected(dlg, *ctx) >= 0) {
                ctx->typed_address = false;
                setup_layout(dlg, *ctx);
            }
            return TRUE;
        case IDC_SETUP_SHORTCUT:
        case IDC_SETUP_AUTOCONNECT:
            setup_stop_countdown(dlg, *ctx);   // the user is still choosing: do not open the session under them
            return TRUE;
        case IDOK:
            switch (ctx->page) {
            case SetupPage::Find: setup_start(dlg, *ctx); break;
            case SetupPage::Running: break;
            case SetupPage::Done: setup_leave_done(dlg, *ctx, ctx->reuse); break;
            case SetupPage::Failed:
                ctx->page = SetupPage::Find;
                ctx->details = false;
                setup_layout(dlg, *ctx);
                SetFocus(GetDlgItem(dlg, IDC_SETUP_PASS));
                break;
            }
            return TRUE;
        case IDCANCEL:
            switch (ctx->page) {
            case SetupPage::Running:
                ctx->cancel = true;                      // run_setup() aborts its next wait; clicking again is harmless
                set_text(dlg, IDC_SETUP_STATUS, tr("Stopping..."));
                break;
            case SetupPage::Done: setup_leave_done(dlg, *ctx, false); break;
            case SetupPage::Failed:
                ctx->result.paired = ctx->close_is_ok;
                EndDialog(dlg, IDCANCEL);
                break;
            case SetupPage::Find:
                // Nothing was changed: with a Mac already paired, go back to it rather than quitting.
                ctx->result.paired = ctx->previous && ctx->previous->paired;
                EndDialog(dlg, IDCANCEL);
                break;
            }
            return TRUE;
        default: break;
        }
        break;
    case WM_CLOSE:
        SendMessageA(dlg, WM_COMMAND, IDCANCEL, 0);
        return TRUE;
    default: break;
    }
    return FALSE;
}

SetupResult run_setup_dialog(HWND owner, const Settings* previous) {
    auto ctx = std::make_shared<SetupCtx>();
    ctx->self = ctx;
    ctx->previous = previous;
    const INT_PTR r = DialogBoxParamA(g_instance, MAKEINTRESOURCEA(IDD_SETUP), owner, setup_proc, LPARAM(ctx.get()));
    LOG_INFO("app", "setup dialog closed (%d, paired=%d, connect=%d)", int(r), int(ctx->result.paired), int(ctx->result.connect_now));
    ctx->browser.reset();
    // The dialog does not end while a run is in progress (Cancel waits for the Mac to be rolled back),
    // so the worker is normally finished here. If it is not, the window is gone and the user must not
    // be left with an invisible process: let the worker finish on its own and go on exiting.
    if (ctx->worker.joinable()) { ctx->cancel = true; ctx->worker.detach(); }
    SetupResult result = std::move(ctx->result);
    ctx->self.reset();   // a detached worker holds its own reference; otherwise this frees the context
    return result;
}

// ── home: the paired Mac ──────────────────────────────────────────────────
enum class LinkView { Checking, Ready, Waiting, Busy };

struct ConnectCtx {
    std::shared_ptr<ConnectCtx> self;        // captured by the background threads (see run_connect_dialog)
    Settings settings;
    std::thread checker;
    bool checking = false;
    std::atomic<bool> cancel_check{false};   // asks a running check (it may be repairing the link) to stop
    WPARAM check_gen = 0;                     // tags WM_LINK_DONE so a stopped check's late report is dropped
    LinkView view = LinkView::Checking;
    LinkStatus link;
    std::string saved_user;
    std::optional<std::string> saved_password;   // from Credential Manager, when "Remember password" is on
    bool other_account = false;                  // "Use another account" was chosen
    DialogFonts fonts;
    HBRUSH card = nullptr;
    // Removing the pairing signs in to the Mac over SSH and can take minutes, so it runs on its own
    // thread; `unpair_req` lives here because the worker holds a pointer into it.
    std::thread unpairer;
    bool unpairing = false, unpair_with_mac = false;
    SetupRequest unpair_req;
    std::vector<std::string> unpair_lines;
};

// Everything the user can press on the home window, disabled while the pairing is being removed.
const int kConnectControls[] = {IDOK, IDC_CONN_MENU, IDC_CONN_AS, IDC_CONN_USER, IDC_CONN_PASS,
                                IDC_CONN_REMEMBER, IDC_CONN_AUTO};
// Controls standing on the white card (painted in WM_ERASEBKGND): they draw on white, not the dialog grey.
const int kCardControls[] = {IDC_CONN_ICON, IDC_CONN_MAC, IDC_CONN_STATUS, IDC_CONN_PROBLEM, IDC_CONN_AS,
                             IDC_CONN_USER_LBL, IDC_CONN_PASS_LBL, IDC_CONN_REMEMBER, IDOK};
constexpr int kCardX = 14, kCardY = 28, kCardW = 272, kCardH = 168;

bool connect_uses_saved(const ConnectCtx& ctx) { return ctx.saved_password.has_value() && !ctx.other_account; }

void connect_layout(HWND dlg, ConnectCtx& ctx) {
    const bool saved = connect_uses_saved(ctx);
    show(dlg, {IDC_CONN_AS}, saved);
    show(dlg, {IDC_CONN_USER_LBL, IDC_CONN_USER, IDC_CONN_PASS_LBL, IDC_CONN_PASS, IDC_CONN_REMEMBER}, !saved);
    if (saved) {
        SetDlgItemTextA(dlg, IDC_CONN_AS, trf("as {0} · <a>Use another account</a>", {ctx.saved_user}).c_str());
        // Centre the link under the Connect button: SysLink has no centring style of its own.
        const RECT card = dlu_rect(dlg, kCardX, kCardY, kCardW, kCardH);
        SIZE ideal{};
        SendDlgItemMessageA(dlg, IDC_CONN_AS, LM_GETIDEALSIZE, WPARAM(card.right - card.left), LPARAM(&ideal));
        const RECT slot = dlu_rect(dlg, 24, 152, 252, 10);
        const int w = std::min<int>(ideal.cx + 2, slot.right - slot.left);
        SetWindowPos(GetDlgItem(dlg, IDC_CONN_AS), nullptr, (card.left + card.right - w) / 2, slot.top, w,
                     std::max<int>(ideal.cy, slot.bottom - slot.top), SWP_NOZORDER | SWP_NOACTIVATE);
    }
    // Starting the session by itself needs a password it can use without asking.
    EnableWindow(GetDlgItem(dlg, IDC_CONN_AUTO), ctx.saved_password.has_value() && !ctx.unpairing);
    InvalidateRect(dlg, nullptr, TRUE);
}

void connect_set_view(HWND dlg, ConnectCtx& ctx, LinkView v, const std::string& status, const std::string& problem) {
    ctx.view = v;
    set_text(dlg, IDC_CONN_STATUS, status);
    set_text(dlg, IDC_CONN_PROBLEM, problem);
    InvalidateRect(GetDlgItem(dlg, IDC_CONN_STATUS), nullptr, TRUE);
    InvalidateRect(GetDlgItem(dlg, IDC_CONN_PROBLEM), nullptr, TRUE);
}

// Stops a check still in progress (a repair can take half a minute) and waits for its thread.
void connect_stop_check(ConnectCtx& ctx) {
    ctx.cancel_check = true;
    if (ctx.checker.joinable()) ctx.checker.join();
    ctx.checking = false;
}

void connect_start_check(HWND dlg, ConnectCtx& ctx) {
    if (ctx.checking) return;
    if (ctx.checker.joinable()) ctx.checker.join();
    ctx.checking = true;
    ctx.cancel_check = false;
    const WPARAM gen = ++ctx.check_gen;
    connect_set_view(dlg, ctx, LinkView::Checking, tr("Checking the connection..."), "");
    auto keep = ctx.self;
    // restore_link, not check_link: after either machine restarted, the tunnel is put back here
    // instead of the user having to run setup again.
    ctx.checker = std::thread([dlg, keep, gen] {
        keep->link = restore_link([keep] { return keep->cancel_check.load(); });
        PostMessageA(dlg, WM_LINK_DONE, gen, 0);
    });
}

void connect_show_status(HWND dlg, ConnectCtx& ctx) {
    if (ctx.checker.joinable()) ctx.checker.join();
    ctx.checking = false;
    if (ctx.link.screen_sharing_reachable) connect_set_view(dlg, ctx, LinkView::Ready, std::string("\xE2\x97\x8F ") + tr("Ready"), "");
    else connect_set_view(dlg, ctx, LinkView::Waiting, std::string("\xE2\x97\x8F ") + tr("Waiting for the Mac"), ctx.link.problem);
}

void connect_load_saved(ConnectCtx& ctx) {
    ctx.saved_user = screen_user_of(ctx.settings);
    ctx.saved_password.reset();
    if (ctx.settings.remember_password) ctx.saved_password = credential_load(kScreenSharingCredential);
}

void connect_save(ConnectCtx& ctx) {
    try { save_settings(ctx.settings); }
    catch (const std::exception& e) { gui_message("scshr", trf("The settings could not be saved: {0}", {e.what()}), true); }
}

void connect_run(HWND dlg, ConnectCtx& ctx) {
    std::string user, password;
    if (connect_uses_saved(ctx)) {
        user = ctx.saved_user;
        password = *ctx.saved_password;
    } else {
        user = dlg_text(dlg, IDC_CONN_USER);
        password = dlg_text(dlg, IDC_CONN_PASS);
        if (user.empty()) { gui_message("scshr", tr("Type the name of the Mac account you want to sign in to."), true); SetFocus(GetDlgItem(dlg, IDC_CONN_USER)); return; }
        // run_viewer() would fall back to a console password prompt, and this process has no console.
        if (password.empty()) { gui_message("scshr", tr("Type the password for that Mac account."), true); SetFocus(GetDlgItem(dlg, IDC_CONN_PASS)); return; }
        ctx.settings.screen_user = user;
        ctx.settings.remember_password = checked(dlg, IDC_CONN_REMEMBER) &&
                                         credential_store(kScreenSharingCredential, user, password);
        if (!ctx.settings.remember_password) {
            credential_delete(kScreenSharingCredential);
            ctx.settings.auto_connect = false;
            check(dlg, IDC_CONN_AUTO, false);
        }
        connect_save(ctx);
        connect_load_saved(ctx);
        if (ctx.saved_password) {
            ctx.other_account = false;
            SetDlgItemTextA(dlg, IDC_CONN_PASS, "");
        }
        connect_layout(dlg, ctx);
    }

    connect_stop_check(ctx);
    run_session(dlg, ctx.settings, user, password);
    connect_start_check(dlg, ctx);
}

void connect_toggle_shortcut(ConnectCtx& ctx) {
    if (shortcut_exists(ctx.settings)) {
        DeleteFileA(ctx.settings.desktop_shortcut.c_str());
        ctx.settings.desktop_shortcut.clear();
    } else {
        std::string why;
        const std::string path = make_desktop_shortcut(mac_label_of(ctx.settings), why);
        if (path.empty()) { gui_message("scshr", trf("The desktop shortcut could not be made: {0}.", {why}), true); return; }
        ctx.settings.desktop_shortcut = path;
    }
    connect_save(ctx);
}

void connect_menu(HWND dlg, ConnectCtx& ctx) {
    HMENU m = CreatePopupMenu();
    AppendMenuA(m, MF_STRING, IDC_CONN_CHECK, tr("Check the connection"));
    AppendMenuA(m, MF_STRING, IDC_CONN_OPTIONS, tr("Options..."));
    AppendMenuA(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(m, MF_STRING, IDC_CONN_SHORTCUT,
                tr(shortcut_exists(ctx.settings) ? "Remove the desktop shortcut" : "Put a shortcut on the desktop"));
    AppendMenuA(m, MF_STRING, IDC_CONN_SETUP_AGAIN, tr("Set up again..."));
    AppendMenuA(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(m, MF_STRING, IDC_CONN_REMOVE, tr("Remove this Mac..."));
    RECT r;
    GetWindowRect(GetDlgItem(dlg, IDC_CONN_MENU), &r);
    const UINT cmd = UINT(TrackPopupMenu(m, TPM_RIGHTALIGN | TPM_TOPALIGN | TPM_RETURNCMD | TPM_NONOTIFY, r.right, r.bottom, 0, dlg, nullptr));
    DestroyMenu(m);
    if (cmd) SendMessageA(dlg, WM_COMMAND, MAKEWPARAM(cmd, 0), 0);
}

void connect_remove(HWND dlg, ConnectCtx& ctx) {
    const std::string label = mac_label_of(ctx.settings);
    const std::string q = trf("Remove the connection to {0}?\r\n\r\n"
                              "This PC will stop being able to reach that Mac until you set it up again.", {label});
    if (MessageBoxA(dlg, q.c_str(), tr("Remove this Mac"), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) return;

    PasswordCtx pc;
    pc.prompt = trf("To clean up the Mac as well, type the password for {0} on {1}. "
                    "Choose Skip to remove the connection from this PC only.", {ctx.settings.ssh_user, label});
    const INT_PTR pr = DialogBoxParamA(g_instance, MAKEINTRESOURCEA(IDD_PASSWORD), dlg, password_proc, LPARAM(&pc));

    SetupRequest& req = ctx.unpair_req;
    req = SetupRequest{};
    req.ssh_host = compose_ssh_host(ctx.settings.ssh_host, ctx.settings.ssh_port);
    req.ssh_user = ctx.settings.ssh_user;
    req.password = pc.password;
    req.expected_hostkey = ctx.settings.ssh_hostkey_sha256;
    ctx.unpair_with_mac = pr == IDOK && !pc.password.empty();
    // The shortcut would only open a Mac this PC can no longer reach.
    if (shortcut_exists(ctx.settings)) DeleteFileA(ctx.settings.desktop_shortcut.c_str());

    ctx.unpairing = true;
    for (int id : kConnectControls) EnableWindow(GetDlgItem(dlg, id), FALSE);
    connect_set_view(dlg, ctx, LinkView::Busy, tr("Removing..."), "");
    auto keep = ctx.self;
    ctx.unpairer = std::thread([dlg, keep] {
        keep->unpair_lines = run_unpair(keep->unpair_with_mac ? &keep->unpair_req : nullptr, false);
        PostMessageA(dlg, WM_UNPAIR_DONE, 0, 0);
    });
}

void connect_remove_done(HWND dlg, ConnectCtx& ctx) {
    if (ctx.unpairer.joinable()) ctx.unpairer.join();
    ctx.unpairing = false;
    for (int id : kConnectControls) EnableWindow(GetDlgItem(dlg, id), TRUE);
    std::string report;
    for (const auto& l : ctx.unpair_lines) report += l + "\r\n";
    if (report.empty()) report = tr("The connection was removed.");
    gui_message(tr("Remove this Mac"), report, false);
    EndDialog(dlg, IDC_CONN_REMOVE);
}

void connect_fonts(HWND dlg, ConnectCtx& ctx) {
    ctx.fonts.make(dlg, 1.9);
    set_font(dlg, IDC_CONN_MAC, ctx.fonts.title);
    set_font(dlg, IDC_CONN_STATUS, ctx.fonts.bold);
}

INT_PTR CALLBACK connect_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp) {
    auto* ctx = reinterpret_cast<ConnectCtx*>(GetWindowLongPtrA(dlg, DWLP_USER));
    switch (msg) {
    case WM_INITDIALOG: {
        SetWindowLongPtrA(dlg, DWLP_USER, LONG_PTR(lp));
        ctx = reinterpret_cast<ConnectCtx*>(lp);
        apply_icon(dlg);
        localize_dialog(dlg);
        ctx->card = CreateSolidBrush(GetSysColor(COLOR_WINDOW));
        connect_fonts(dlg, *ctx);
        SetDlgItemTextA(dlg, IDC_CONN_MENU, "\xE2\x80\xA6");
        set_text(dlg, IDC_CONN_MAC, mac_label_of(ctx->settings));
        connect_load_saved(*ctx);
        set_text(dlg, IDC_CONN_USER, ctx->saved_user);
        check(dlg, IDC_CONN_REMEMBER, ctx->settings.remember_password);
        check(dlg, IDC_CONN_AUTO, ctx->settings.auto_connect && ctx->saved_password.has_value());
        connect_layout(dlg, *ctx);
        connect_start_check(dlg, *ctx);
        SetFocus(GetDlgItem(dlg, connect_uses_saved(*ctx) ? IDOK : IDC_CONN_PASS));
        return FALSE;
    }
    case WM_DESTROY:
        if (ctx && ctx->card) { DeleteObject(ctx->card); ctx->card = nullptr; }
        break;
    case WM_DPICHANGED:
        PostMessageA(dlg, WM_REFONT, 0, 0);
        break;
    case WM_REFONT:
        if (!ctx) break;
        localize_dialog_font(dlg);
        connect_fonts(dlg, *ctx);
        connect_layout(dlg, *ctx);
        return TRUE;
    case WM_ERASEBKGND: {
        // Painted here rather than in WM_PAINT so themed buttons and the link, which ask their parent to
        // draw what is behind them, get the card too.
        HDC dc = HDC(wp);
        RECT all;
        GetClientRect(dlg, &all);
        FillRect(dc, &all, GetSysColorBrush(COLOR_BTNFACE));
        const RECT card = dlu_rect(dlg, kCardX, kCardY, kCardW, kCardH);
        const int radius = MulDiv(8, int(GetDpiForWindow(dlg)), 96);
        HPEN pen = CreatePen(PS_SOLID, 1, RGB(222, 222, 222));
        HGDIOBJ op = SelectObject(dc, pen);
        HGDIOBJ ob = SelectObject(dc, ctx && ctx->card ? HGDIOBJ(ctx->card) : GetStockObject(WHITE_BRUSH));
        RoundRect(dc, card.left, card.top, card.right, card.bottom, radius, radius);
        SelectObject(dc, ob);
        SelectObject(dc, op);
        DeleteObject(pen);
        SetWindowLongPtrA(dlg, DWLP_MSGRESULT, TRUE);
        return TRUE;
    }
    case WM_LINK_DONE:
        if (ctx->checking && wp == ctx->check_gen) connect_show_status(dlg, *ctx);
        return TRUE;
    case WM_UNPAIR_DONE:
        connect_remove_done(dlg, *ctx);
        return TRUE;
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC: {
        if (!ctx) break;
        const int id = GetDlgCtrlID(HWND(lp));
        if (std::find(std::begin(kCardControls), std::end(kCardControls), id) == std::end(kCardControls)) break;
        HDC dc = HDC(wp);
        SetBkMode(dc, TRANSPARENT);
        if (id == IDC_CONN_STATUS)
            SetTextColor(dc, ctx->view == LinkView::Ready ? kGreen : ctx->view == LinkView::Waiting ? kAmber : kGrey);
        else if (id == IDC_CONN_PROBLEM || id == IDC_CONN_AS)
            SetTextColor(dc, kGrey);
        return INT_PTR(ctx->card ? ctx->card : GetStockObject(WHITE_BRUSH));
    }
    case WM_NOTIFY: {
        const auto* nm = reinterpret_cast<const NMHDR*>(lp);
        if (ctx && !ctx->unpairing && nm->idFrom == IDC_CONN_AS && (nm->code == NM_CLICK || nm->code == NM_RETURN)) {
            ctx->other_account = true;
            SetDlgItemTextA(dlg, IDC_CONN_PASS, "");
            check(dlg, IDC_CONN_REMEMBER, true);
            connect_layout(dlg, *ctx);
            SetFocus(GetDlgItem(dlg, IDC_CONN_USER));
            SendDlgItemMessageA(dlg, IDC_CONN_USER, EM_SETSEL, 0, -1);
            return TRUE;
        }
        break;
    }
    case WM_COMMAND:
        if (ctx && ctx->unpairing) return TRUE;      // never end the dialog while the worker is running
        switch (LOWORD(wp)) {
        case IDOK: connect_run(dlg, *ctx); return TRUE;
        case IDC_CONN_MENU: connect_menu(dlg, *ctx); return TRUE;
        case IDC_CONN_CHECK: connect_start_check(dlg, *ctx); return TRUE;
        case IDC_CONN_AUTO:
            ctx->settings.auto_connect = checked(dlg, IDC_CONN_AUTO);
            connect_save(*ctx);
            return TRUE;
        case IDC_CONN_SHORTCUT: connect_toggle_shortcut(*ctx); return TRUE;
        case IDC_CONN_SETUP_AGAIN:
            connect_stop_check(*ctx);
            EndDialog(dlg, IDC_CONN_SETUP_AGAIN);
            return TRUE;
        case IDC_CONN_OPTIONS: {
            const std::string language = ctx->settings.language;
            OptionsCtx oc{&ctx->settings};
            if (DialogBoxParamA(g_instance, MAKEINTRESOURCEA(IDD_OPTIONS), dlg, options_proc, LPARAM(&oc)) != IDOK) return TRUE;
            connect_save(*ctx);
            // A new language: run_gui() opens the home window again, written in it.
            if (ctx->settings.language != language) {
                connect_stop_check(*ctx);
                EndDialog(dlg, IDC_CONN_OPTIONS);
            }
            return TRUE;
        }
        case IDC_CONN_REMOVE:
            connect_stop_check(*ctx);
            connect_remove(dlg, *ctx);
            return TRUE;
        case IDCANCEL:
            connect_stop_check(*ctx);
            EndDialog(dlg, IDCANCEL);
            return TRUE;
        default: break;
        }
        break;
    case WM_CLOSE:
        SendMessageA(dlg, WM_COMMAND, IDCANCEL, 0);
        return TRUE;
    default: break;
    }
    return FALSE;
}

int run_connect_dialog(HWND owner, const Settings& s) {
    auto ctx = std::make_shared<ConnectCtx>();
    ctx->self = ctx;
    ctx->settings = s;
    const INT_PTR r = DialogBoxParamA(g_instance, MAKEINTRESOURCEA(IDD_CONNECT), owner, connect_proc, LPARAM(ctx.get()));
    LOG_INFO("app", "connect dialog closed (%d)", int(r));
    // A link check (ICMP + RFB probe, up to ~7 s) may still be running: it holds its own reference to
    // the context, so it is left to finish (or die with the process) instead of keeping a windowless
    // process alive. Removing the pairing is different: it is mid-way through changing this PC and the
    // Mac, and the dialog shows "Removing..." until it is done, so that one is waited for.
    ctx->cancel_check = true;
    if (ctx->checker.joinable()) ctx->checker.detach();
    if (ctx->unpairer.joinable()) ctx->unpairer.join();
    ctx->self.reset();
    return int(r);
}

}  // namespace

void gui_message(const char* title, const std::string& text, bool error) {
    MessageBoxA(GetActiveWindow(), text.c_str(), title, MB_OK | (error ? MB_ICONERROR : MB_ICONINFORMATION));
}

int run_gui(HINSTANCE instance, bool connect_now) {
    g_instance = instance;
    // The GUI has no console: keep a log where support can find it (shutdown stages included).
    if (const char* la = std::getenv("LOCALAPPDATA")) {
        const std::string dir = std::string(la) + "\\scshr";
        CreateDirectoryA(dir.c_str(), nullptr);
        log_set_file(dir + "\\scshr-gui.log");
        LOG_INFO("app", "scshr GUI started%s", connect_now ? " (--connect)" : "");
    }
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    INITCOMMONCONTROLSEX icc{sizeof(INITCOMMONCONTROLSEX), ICC_STANDARD_CLASSES | ICC_PROGRESS_CLASS | ICC_BAR_CLASSES | ICC_LINK_CLASS};
    InitCommonControlsEx(&icc);

    // The desktop shortcut and "Connect as soon as scshr opens" go straight to the session, once per
    // launch. Closing that session ends scshr; if it could not start, the home window explains why.
    bool may_autoconnect = true;
    for (;;) {
        auto s = load_settings();
        set_language(resolve_language(s ? s->language : std::string()));
        if (!s || !s->paired) {
            const Settings* prev = s ? &*s : nullptr;
            const SetupResult sr = run_setup_dialog(nullptr, prev);
            if (!sr.paired) break;
            may_autoconnect = false;
            if (sr.connect_now)
                if (auto fresh = load_settings()) run_session(nullptr, *fresh, sr.user, sr.password);
            continue;                                   // re-read the settings setup just wrote
        }
        if (may_autoconnect && (connect_now || s->auto_connect) && s->remember_password) {
            may_autoconnect = false;
            if (auto pw = credential_load(kScreenSharingCredential)) {
                if (run_session(nullptr, *s, screen_user_of(*s), *pw) == ViewerExit::Closed) break;
            }
        }
        may_autoconnect = false;
        const int r = run_connect_dialog(nullptr, *s);
        // IDC_CONN_SETUP_AGAIN → setup with the current settings; IDC_CONN_REMOVE → the settings are gone,
        // so the next pass lands on setup by itself; IDC_CONN_OPTIONS → the language changed, so the next
        // pass shows the home window in it. Anything else (including a dialog failure) quits.
        if (r == IDC_CONN_SETUP_AGAIN) {
            const SetupResult sr = run_setup_dialog(nullptr, &*s);
            if (!sr.paired) break;
            if (sr.connect_now)
                if (auto fresh = load_settings()) run_session(nullptr, *fresh, sr.user, sr.password);
            continue;
        }
        if (r != IDC_CONN_REMOVE && r != IDC_CONN_OPTIONS) break;
    }

    LOG_INFO("app", "GUI closed; exiting");
    CoUninitialize();
    return 0;
}

}  // namespace scshr::app
