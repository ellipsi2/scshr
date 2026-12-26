#include "tests/test.h"

#include "app/i18n.h"
#include "app/settings.h"

#include <algorithm>
#include <cctype>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using namespace scshr::app;

namespace {

std::vector<std::string> placeholders(std::string_view s) {
    std::vector<std::string> out;
    for (size_t i = 0; i + 2 < s.size(); ++i)
        if (s[i] == '{' && s[i + 1] >= '0' && s[i + 1] <= '9' && s[i + 2] == '}') out.emplace_back(s.substr(i, 3));
    std::sort(out.begin(), out.end());
    return out;
}

size_t count(std::string_view s, std::string_view what) {
    size_t n = 0;
    for (size_t p = s.find(what); p != std::string_view::npos; p = s.find(what, p + what.size())) ++n;
    return n;
}

// "&C" in "연결(&C)" must stay the same letter as in "&Connect"; "&&" is a literal ampersand.
std::string accelerator(std::string_view s) {
    for (size_t i = 0; i + 1 < s.size(); ++i) {
        if (s[i] != '&') continue;
        if (s[i + 1] == '&') { ++i; continue; }
        return std::string(1, char(std::tolower(static_cast<unsigned char>(s[i + 1]))));
    }
    return {};
}

struct LanguageScope {
    Lang saved = language();
    ~LanguageScope() { set_language(saved); }
};

}  // namespace

TEST(i18n_format_placeholders) {
    CHECK_EQ(format_placeholders("{1} before {0}", {"a", "b"}), std::string("b before a"));
    CHECK_EQ(format_placeholders("port {0}, again {0}", {"51820"}), std::string("port 51820, again 51820"));
    CHECK_EQ(format_placeholders("{2} has no argument", {"a"}), std::string("{2} has no argument"));
    CHECK_EQ(format_placeholders("{x} {} {", {"a"}), std::string("{x} {} {"));
}

TEST(i18n_catalog_is_consistent) {
    // Every translation keeps what the code and the dialogs rely on: the same placeholders, the same
    // accelerator letter and the same links; and each English text appears once.
    std::set<std::string_view> seen;
    for (const Translation& t : translations()) {
        CHECK(seen.insert(t.en).second);
        for (const char* other : {t.ko, t.ja}) {
            const std::string_view o = other;
            if (o.empty() || placeholders(o) != placeholders(t.en) || accelerator(o) != accelerator(t.en) ||
                count(o, "<a>") != count(t.en, "<a>") || count(o, "</a>") != count(t.en, "</a>") ||
                count(o, "\r\n") != count(t.en, "\r\n")) {
                std::printf("  inconsistent translation of \"%s\": \"%s\"\n", t.en, other);
                CHECK(false);
            }
        }
    }
}

TEST(i18n_language_switch) {
    LanguageScope keep;
    set_language(Lang::En);
    CHECK_EQ(std::string(tr("Choose your Mac")), std::string("Choose your Mac"));
    set_language(Lang::Ko);
    CHECK_EQ(std::string(tr("Choose your Mac")), std::string("Mac 선택"));
    CHECK_EQ(trf("Step {0} of {1}: {2}", {"3", "8", "x"}), std::string("3/8단계: x"));
    set_language(Lang::Ja);
    CHECK_EQ(std::string(tr("Choose your Mac")), std::string("Mac を選択"));
    // Text outside the catalog is shown as it is.
    CHECK_EQ(std::string(tr("not in the catalog")), std::string("not in the catalog"));
}

TEST(i18n_language_setting) {
    CHECK(resolve_language("en") == Lang::En);
    CHECK(resolve_language("ko") == Lang::Ko);
    CHECK(resolve_language("ja") == Lang::Ja);
    CHECK(resolve_language("auto") == windows_language());

    CHECK_EQ(Settings{}.language, std::string("auto"));
    Settings s;
    s.language = "ja";
    CHECK_EQ(parse_settings(serialize_settings(s)).language, std::string("ja"));
}
