#pragma once
// User-facing text in English, Korean and Japanese.
//
// The English text is the key: code writes tr("Choose your Mac"), and the catalog in i18n.cpp maps that
// sentence to its Korean and Japanese forms. Text that is not in the catalog comes back as it is, so a
// missing entry shows English rather than nothing. Values are spliced in with trf() and numbered
// placeholders ({0}, {1}, ...) because word order differs between the three languages.
//
// The language is process-wide. It stays English until the launcher picks one (run_gui, from the saved
// setting or the Windows display languages), so the CLI and the unit tests always speak English.
#include <windows.h>

#include <initializer_list>
#include <span>
#include <string>
#include <string_view>

namespace scshr::app {

enum class Lang { En, Ko, Ja };

// First of the user's preferred Windows display languages that scshr speaks; English otherwise.
Lang windows_language();
// Settings value ("en" | "ko" | "ja" | "auto" / anything else) → language ("auto" asks Windows).
Lang resolve_language(const std::string& setting);

void set_language(Lang lang);
Lang language();

const char* tr(const char* en);
std::string trf(const char* en, std::initializer_list<std::string_view> args);
// Replaces {0}, {1}, ... in `pattern`; placeholders without an argument stay as they are.
std::string format_placeholders(std::string_view pattern, std::initializer_list<std::string_view> args);

// Translates a dialog's caption and every child control's text (the English text in scshr.rc), and gives
// Korean and Japanese the system's font for that script (Malgun Gothic, Yu Gothic UI) instead of the fallback
// glyphs of the templates' MS Shell Dlg.
void localize_dialog(HWND dlg);
// Just the font part, again after a DPI change (the size follows the window's DPI). No-op in English.
void localize_dialog_font(HWND dlg);

struct Translation {
    const char* en;
    const char* ko;
    const char* ja;
};
std::span<const Translation> translations();

}  // namespace scshr::app
