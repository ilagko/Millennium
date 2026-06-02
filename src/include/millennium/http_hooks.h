/**
 * ==================================================
 *   _____ _ _ _             _
 *  |     |_| | |___ ___ ___|_|_ _ _____
 *  | | | | | | | -_|   |   | | | |     |
 *  |_|_|_|_|_|_|___|_|_|_|_|_|___|_|_|_|
 *
 * ==================================================
 *
 * Copyright (c) 2026 Project Millennium
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#pragma once

#include "millennium/fwd_decl.h"
#include "millennium/cdp_api.h"
#include "millennium/plugin_manager.h"
#include "millennium/thread_pool.h"

#include <atomic>
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <functional>
#include <utility>
#include <format>
#include <memory>
#include <nlohmann/json.hpp>
#include <regex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_set>

extern std::atomic<unsigned long long> g_hookedModuleId;
std::string get_cdp_isolated_ctx_script();

/**
 * Millennium will not load JavaScript into the following URLs to favor user safety.
 * This is a list of URLs that may have sensitive information or are not safe to load JavaScript into.
 */
static const std::vector<std::string> g_js_hook_blacklist = { "https://checkout\\.steampowered\\.com/.*" };

// clang-format off
/** Millennium will not hook the following URLs to favor user safety. (Neither JavaScript nor CSS will be injected into these URLs.) */
static const std::unordered_set<std::string> g_js_and_css_hook_blacklist = {
    /** Ignore paypal related content */
    R"(https?:\/\/(?:[\w-]+\.)*paypal\.com\/[^\s"']*)",
    R"(https?:\/\/(?:[\w-]+\.)*paypalobjects\.com\/[^\s"']*)",
    R"(https?:\/\/(?:[\w-]+\.)*recaptcha\.net\/[^\s"']*)",

    /** Ignore youtube related content */
    R"(https?://(?:[\w-]+\.)*(?:youtube(?:-nocookie)?|youtu|ytimg|googlevideo|googleusercontent|studioyoutube)\.com/[^\s"']*)",
    R"(https?://(?:[\w-]+\.)*youtu\.be/[^\s"']*)",

    /** Ignore Chrome Web Store (causes a webhelper crash on Fetch.fulfillRequest) */
    R"(https?:\/\/(?:[\w-]+\.)*chromewebstore\.google\.com\/[^\s"']*)",
};
// clang-format on

static const std::vector<std::string> g_browser_hook_allowed_hosts = {
    "store.steampowered.com",
    "steamcommunity.com",
    "help.steampowered.com",
    "checkout.steampowered.com",
    "steam.tv",
};

inline std::string lower_ascii(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch)
    {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

inline std::string host_from_url(const std::string& url)
{
    const size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) {
        return {};
    }

    const std::string scheme = lower_ascii(url.substr(0, scheme_end));
    if (scheme != "http" && scheme != "https") {
        return {};
    }

    const size_t authority_start = scheme_end + 3;
    const size_t authority_end = url.find_first_of("/?#", authority_start);
    std::string authority = url.substr(authority_start, authority_end == std::string::npos ? std::string::npos : authority_end - authority_start);

    if (const size_t userinfo_end = authority.rfind('@'); userinfo_end != std::string::npos) {
        authority = authority.substr(userinfo_end + 1);
    }

    if (!authority.empty() && authority.front() == '[') {
        return {};
    }

    if (const size_t port_start = authority.find(':'); port_start != std::string::npos) {
        authority = authority.substr(0, port_start);
    }

    authority = lower_ascii(authority);
    while (!authority.empty() && authority.back() == '.') {
        authority.pop_back();
    }
    return authority;
}

inline bool host_matches_allowed_host(std::string_view host, std::string_view allowed_host)
{
    if (host == allowed_host) {
        return true;
    }

    return host.size() > allowed_host.size() && host.ends_with(allowed_host) && host[host.size() - allowed_host.size() - 1] == '.';
}

inline bool is_browser_hook_allowed_url(const std::string& url)
{
    const std::string host = host_from_url(url);
    if (host.empty()) {
        return false;
    }

    return std::any_of(g_browser_hook_allowed_hosts.begin(), g_browser_hook_allowed_hosts.end(), [&host](const std::string& allowed_host)
    {
        return host_matches_allowed_host(host, allowed_host);
    });
}

inline std::vector<std::string> get_browser_hook_url_patterns()
{
    std::vector<std::string> patterns;
    patterns.reserve(g_browser_hook_allowed_hosts.size() * 4);

    for (const auto& host : g_browser_hook_allowed_hosts) {
        patterns.push_back(std::format("http://{}/*", host));
        patterns.push_back(std::format("https://{}/*", host));
        patterns.push_back(std::format("http://*.{}/*", host));
        patterns.push_back(std::format("https://*.{}/*", host));
    }

    return patterns;
}

class network_hook_ctl
{
  public:
    network_hook_ctl(std::shared_ptr<plugin_manager> plugin_manager);
    ~network_hook_ctl();

    void set_cdp_client(std::shared_ptr<cdp_client> cdp);

    enum TagTypes
    {
        STYLESHEET,
        JAVASCRIPT
    };

    struct hook_t
    {
        std::string path;
        std::regex url_pattern;
        TagTypes type;
    };

    struct hook_item
    {
        hook_t hook;
        unsigned long long id;
    };

    void init();
    unsigned long long add_hook(const hook_t& hook);
    bool remove_hook(unsigned long long hookId);
    std::vector<hook_item> get_hook_list() const;

    void set_dynamic_css_provider(std::function<std::pair<std::string, std::string>()> provider);

    void shutdown();
    const char* get_ftp_url() const
    {
        return m_ftp_url;
    }

  private:
    std::shared_ptr<plugin_manager> m_plugin_manager;
    std::shared_ptr<cdp_client> m_cdp;

    struct processed_hooks
    {
        // clang-format off
        void add_stylesheet(const std::string& href)
        {
            m_css += std::format(R"(<link rel="stylesheet" href="{}">)""\n", href);
        }
        void add_script_module(const std::string& href)
        {
            m_preloads += std::format(R"(<link rel="modulepreload" href="{}" fetchpriority="high">)""\n", href);
            m_scripts += std::format(R"(<script type="module" src="{}"></script>)""\n", href);
        }
        void add_inline_style(const std::string& id, const std::string& css)
        {
            m_css += std::format(R"(<style id="{}">{}</style>)""\n", id, css);
        }
        // clang-format on

        const std::string& css() const
        {
            return m_css;
        }
        const std::string& preloads() const
        {
            return m_preloads;
        }
        const std::string& scripts() const
        {
            return m_scripts;
        }

      private:
        std::string m_css, m_preloads, m_scripts;
    };

    std::function<std::pair<std::string, std::string>()> m_dynamic_css_provider;

    std::atomic<bool> m_shutdown{ false };
    mutable std::shared_mutex m_hook_list_mtx;
    std::unique_ptr<thread_pool> m_thread_pool;
    std::shared_ptr<std::vector<hook_item>> m_hook_list_ptr;

    const char* m_ftp_url = "https://millennium.ftp/";
    const char* m_themes_url = "https://millennium.host/v1/themes/";

    /** Maintain backwards compatibility for themes that explicitly rely on this url */
    const char* m_legacy_hook_url = "https://pseudo.millennium.app/";
    const char* m_legacy_virt_js_url = "https://js.millennium.app/";
    const char* m_legacy_virt_css_url = "https://css.millennium.app/";

    /** list of all FTP related urls */
    const std::vector<const char*> m_ftpUrls = { this->m_ftp_url, this->m_themes_url, this->m_legacy_virt_js_url, this->m_legacy_virt_css_url, this->m_legacy_hook_url };

    bool is_vfs_request(const nlohmann::basic_json<>& message);
    void vfs_request_handler(const nlohmann::basic_json<>& message);
    void mime_doc_request_handler(const nlohmann::basic_json<>& message);
    std::filesystem::path path_from_url(const std::string& requestUrl);
    processed_hooks apply_user_webkit_hooks(const std::string& requestUrl) const;
    std::string patch_document(const std::string& requestUrl, const std::string& original) const;
    std::string inject_into_document_head(const std::string& original, const std::string& content) const;
};
