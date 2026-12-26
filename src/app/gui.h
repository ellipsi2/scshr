#pragma once
// Launcher GUI (pure Win32 + comctl32 v6; no framework). Entered when scshr.exe starts without
// command-line arguments. Owns the whole non-technical user journey:
//
//   not paired  → Setup (choose the Mac found on the network or type its address, one administrator
//                 account → progress → done: desktop shortcut / connect on open → the session opens)
//   paired      → Home (Mac name + live link status, [Connect] with the saved account or another one,
//                 "Connect as soon as scshr opens"; menu: Check, Options, shortcut, Set up again, Remove)
//   connected   → the launcher hides, the viewer runs (app/viewer.h); a dropped connection is retried
//                 inside the session window, which only returns when the user gives up or closes it.
//
// All text is plain language: no mention of keys, WireGuard, routes or ports unless something
// failed and the detail explains what to do (e.g. "forward UDP port 51820 to the Mac").
#include <windows.h>

#include <string>

namespace scshr::app {

// `connect_now` (`scshr --connect`, the desktop shortcut) opens the session straight away when a password
// is saved; closing that session then ends scshr.
int run_gui(HINSTANCE instance, bool connect_now);

// Shows a plain-language error/notice box owned by the current foreground window.
void gui_message(const char* title, const std::string& text, bool error);   // UTF-8

}  // namespace scshr::app
