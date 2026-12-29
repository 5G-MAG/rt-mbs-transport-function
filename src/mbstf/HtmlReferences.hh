#ifndef _MBS_TF_HTML_REFERENCES_HH_
#define _MBS_TF_HTML_REFERENCES_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the resources that an HTML document or a style sheet refers to
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <cctype>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "common.hh"

MBSTF_NAMESPACE_START

/** What an Application Service Entry Point document that is an HTML page refers to, as the resources that the page is rendered from.
 *
 * The specification does not say which references of a document are expected to be retrieved by HTTP GET; this reader takes the subresources that a browser fetches
 * when it renders the page, the references of the page to other pages (a, area) being navigation and not resources of it:
 *  - img, source, script, audio, video, track, embed, iframe, frame, input of the type image: src; img and source: srcset; video: poster; object: data;
 *  - link: href, when its rel is stylesheet, icon, apple-touch-icon, preload, modulepreload or manifest;
 *  - the style elements, the style attributes and the style sheets that are read: url() and @import.
 * A reference that is not a URL to get (an empty one, a fragment of the page, data:, javascript:, mailto:, tel:, about: and blob:) is left out, the fragment of a URL is taken
 * off, and each URL is given once, in the order of the document. The base element changes what the relative references are relative to.
 *
 * It is a reader for the references and not a parser of HTML: the markup that is not understood is passed over.
 */
namespace htmlrefs {

struct Document {
    std::vector<std::string> references;   ///< the references as the document gives them (not resolved), once each
    std::optional<std::string> base;       ///< the href of the base element, as given
};

namespace detail {

inline std::string lower(std::string_view text)
{
    std::string out(text);
    for (char &c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

inline bool is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f'; }

inline std::string trim(std::string_view text)
{
    size_t first = 0, last = text.size();
    while (first < last && is_space(text[first])) first++;
    while (last > first && is_space(text[last - 1])) last--;
    return std::string(text.substr(first, last - first));
}

/** The reference as a URL to get, none when it is not one. */
inline std::optional<std::string> fetchable(std::string_view reference)
{
    std::string ref = trim(reference);
    if (ref.empty() || ref[0] == '#') return std::nullopt;
    const std::string head = lower(std::string_view(ref).substr(0, 12));
    for (const char *scheme : {"data:", "javascript:", "mailto:", "tel:", "about:", "blob:"}) {
        if (head.rfind(scheme, 0) == 0) return std::nullopt;
    }
    const size_t fragment = ref.find('#');
    if (fragment != std::string::npos) ref.erase(fragment);
    if (ref.empty()) return std::nullopt;
    return ref;
}

inline void add(Document &document, std::string_view reference)
{
    const auto url = fetchable(reference);
    if (!url) return;
    for (const auto &have : document.references) {
        if (have == *url) return;
    }
    document.references.push_back(*url);
}

/** The url() values and the @import strings of a style sheet, or of the text of a style element or attribute. */
inline void css(Document &document, std::string_view text)
{
    std::string sheet;
    sheet.reserve(text.size());
    for (size_t i = 0; i < text.size();) {
        if (text[i] == '/' && i + 1 < text.size() && text[i + 1] == '*') {
            const size_t end = text.find("*/", i + 2);
            i = end == std::string_view::npos ? text.size() : end + 2;
            sheet += ' ';
        } else {
            sheet += text[i++];
        }
    }
    const std::string low = lower(sheet);
    for (size_t i = 0; i < sheet.size();) {
        if (low.compare(i, 4, "url(") == 0 && (i == 0 || !(std::isalnum(static_cast<unsigned char>(low[i - 1])) || low[i - 1] == '-' || low[i - 1] == '_'))) {
            size_t at = i + 4;
            while (at < sheet.size() && is_space(sheet[at])) at++;
            std::string value;
            if (at < sheet.size() && (sheet[at] == '"' || sheet[at] == '\'')) {
                const char quote = sheet[at++];
                while (at < sheet.size() && sheet[at] != quote) value += sheet[at++];
            } else {
                while (at < sheet.size() && sheet[at] != ')') value += sheet[at++];
            }
            add(document, value);
            i = at;
        } else if (low.compare(i, 7, "@import") == 0) {
            size_t at = i + 7;
            while (at < sheet.size() && is_space(sheet[at])) at++;
            if (at < sheet.size() && (sheet[at] == '"' || sheet[at] == '\'')) {
                const char quote = sheet[at++];
                std::string value;
                while (at < sheet.size() && sheet[at] != quote) value += sheet[at++];
                add(document, value);
            }
            i = at;
        } else {
            i++;
        }
    }
}

/** The candidates of a srcset attribute: the URL of each, which is what comes before the first space. */
inline void srcset(Document &document, std::string_view value)
{
    size_t from = 0;
    while (from <= value.size()) {
        size_t comma = value.find(',', from);
        if (comma == std::string_view::npos) comma = value.size();
        const std::string candidate = trim(value.substr(from, comma - from));
        const size_t space = candidate.find_first_of(" \t\r\n\f");
        add(document, space == std::string::npos ? candidate : candidate.substr(0, space));
        from = comma + 1;
    }
}

struct Attribute {
    std::string name;
    std::string value;
};

inline const std::string *find(const std::vector<Attribute> &attributes, const char *name)
{
    for (const auto &attribute : attributes) {
        if (attribute.name == name) return &attribute.value;
    }
    return nullptr;
}

inline bool rel_is_resource(const std::string &rel)
{
    size_t from = 0;
    const std::string low = lower(rel);
    while (from < low.size()) {
        while (from < low.size() && is_space(low[from])) from++;
        size_t to = from;
        while (to < low.size() && !is_space(low[to])) to++;
        const std::string token = low.substr(from, to - from);
        if (token == "stylesheet" || token == "icon" || token == "apple-touch-icon" || token == "preload" || token == "modulepreload" || token == "manifest") return true;
        from = to;
    }
    return false;
}

}  // namespace detail

/** The references of an HTML document. */
inline Document parseHtml(std::string_view html)
{
    using namespace detail;
    Document document;
    const size_t n = html.size();
    size_t i = 0;
    while (i < n) {
        if (html[i] != '<') { i++; continue; }
        if (html.compare(i, 4, "<!--") == 0) {
            const size_t end = html.find("-->", i + 4);
            i = end == std::string_view::npos ? n : end + 3;
            continue;
        }
        if (i + 1 >= n) break;
        if (html[i + 1] == '/' || html[i + 1] == '!' || html[i + 1] == '?') {
            const size_t end = html.find('>', i + 1);
            i = end == std::string_view::npos ? n : end + 1;
            continue;
        }
        size_t at = i + 1;
        std::string name;
        while (at < n && (std::isalnum(static_cast<unsigned char>(html[at])) || html[at] == '-' || html[at] == ':')) name += static_cast<char>(std::tolower(static_cast<unsigned char>(html[at++])));
        if (name.empty()) { i++; continue; }

        std::vector<Attribute> attributes;
        while (at < n && html[at] != '>') {
            while (at < n && (is_space(html[at]) || html[at] == '/')) at++;
            if (at >= n || html[at] == '>') break;
            std::string key;
            while (at < n && !is_space(html[at]) && html[at] != '=' && html[at] != '>' && html[at] != '/') key += static_cast<char>(std::tolower(static_cast<unsigned char>(html[at++])));
            while (at < n && is_space(html[at])) at++;
            std::string value;
            if (at < n && html[at] == '=') {
                at++;
                while (at < n && is_space(html[at])) at++;
                if (at < n && (html[at] == '"' || html[at] == '\'')) {
                    const char quote = html[at++];
                    while (at < n && html[at] != quote) value += html[at++];
                    if (at < n) at++;
                } else {
                    while (at < n && !is_space(html[at]) && html[at] != '>') value += html[at++];
                }
            }
            if (key.empty()) { at++; continue; }
            if (!find(attributes, key.c_str())) attributes.push_back({key, value});
        }
        i = at < n ? at + 1 : n;

        if (const std::string *style = find(attributes, "style")) css(document, *style);
        const auto take = [&](const char *attribute) { if (const std::string *value = find(attributes, attribute)) add(document, *value); };

        if (name == "base") {
            if (const std::string *href = find(attributes, "href"); href && !document.base) {
                const std::string value = trim(*href);
                if (!value.empty()) document.base = value;
            }
        } else if (name == "img" || name == "source") {
            take("src");
            if (const std::string *set = find(attributes, "srcset")) srcset(document, *set);
        } else if (name == "script" || name == "audio" || name == "track" || name == "embed" || name == "iframe" || name == "frame") {
            take("src");
        } else if (name == "video") {
            take("src");
            take("poster");
        } else if (name == "object") {
            take("data");
        } else if (name == "input") {
            if (const std::string *type = find(attributes, "type"); type && lower(trim(*type)) == "image") take("src");
        } else if (name == "link") {
            if (const std::string *rel = find(attributes, "rel"); rel && rel_is_resource(*rel)) take("href");
        }

        if (name == "script" || name == "style") {
            /* The text of the element is not markup: it is read to its end tag. */
            size_t end = i;
            const std::string close = "</" + name;
            for (;;) {
                end = html.find('<', end);
                if (end == std::string_view::npos) { end = n; break; }
                if (lower(html.substr(end, close.size())) == close) break;
                end++;
            }
            if (name == "style") css(document, html.substr(i, end - i));
            const size_t gt = end < n ? html.find('>', end) : std::string_view::npos;
            i = gt == std::string_view::npos ? n : gt + 1;
        }
    }
    return document;
}

/** The references of a style sheet. */
inline Document parseCss(std::string_view text)
{
    Document document;
    detail::css(document, text);
    return document;
}

}  // namespace htmlrefs

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_HTML_REFERENCES_HH_ */
