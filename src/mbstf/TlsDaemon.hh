#ifndef MBSTF_TLS_DAEMON_HH
#define MBSTF_TLS_DAEMON_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: libmicrohttpd daemons, with TLS when a certificate is given
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

#include <microhttpd.h>

#include <sys/socket.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include "common.hh"

MBSTF_NAMESPACE_START

/** The files of a TLS certificate. A server given these speaks HTTPS and nothing else.
 *
 * TS 26.517 V19.3.0 clause 8.2.1.1: "TLS [24] shall be supported on these interfaces". Where it is given, it is never optional at run time: a
 * certificate that cannot be used leaves the server off, and never serving cleartext in its place.
 */
struct TlsFiles {
    std::string certificate;                       //!< PEM file: the certificate, followed by any intermediates
    std::string privateKey;                        //!< PEM file: the private key of the certificate
    std::optional<std::string> privateKeyPassword; //!< the password of the private key, if it is encrypted
};

/** The text of those files, as the TLS library takes it. Keep it alive for as long as the daemon runs. */
struct TlsPem {
    std::string certificate;
    std::string privateKey;
    std::optional<std::string> privateKeyPassword;
};

/** Read the files. Both have to exist and not be empty; \p error says which one was not. */
inline bool loadTlsPem(const TlsFiles &files, TlsPem &pem, std::string &error)
{
    auto read = [&error](const std::string &path, const char *what, std::string &text) -> bool {
        std::ifstream in(path, std::ios::binary);
        if (!in) { error = std::string("cannot read the TLS ") + what + " file \"" + path + "\""; return false; }
        std::ostringstream contents;
        contents << in.rdbuf();
        if (contents.str().empty()) { error = std::string("the TLS ") + what + " file \"" + path + "\" is empty"; return false; }
        text = contents.str();
        return true;
    };
    if (MHD_is_feature_supported(MHD_FEATURE_TLS) != MHD_YES) {
        error = "libmicrohttpd was built without TLS support";
        return false;
    }
    TlsPem loaded;
    if (!read(files.certificate, "certificate", loaded.certificate) || !read(files.privateKey, "private key", loaded.privateKey)) return false;
    loaded.privateKeyPassword = files.privateKeyPassword;
    pem = std::move(loaded);
    return true;
}

/** Whether the TLS library takes the certificate and the private key, and if not, in its own words. libmicrohttpd gives the PEM text to the
 * library when it starts a daemon and does not start one that the library refuses (a key that is not the certificate's, a key that does not
 * open with the password, text that is not PEM). A daemon without a listen socket, started and stopped again, asks that question and binds
 * nothing. \p with_password leaves out the password that is configured, to find out whether the key needs one. */
inline bool tlsLibraryTakes(const TlsPem &pem, bool with_password, std::string &reason)
{
    struct Log {
        static void collect(void *cls, const char *format, va_list args)
        {
            auto *text = static_cast<std::string *>(cls);
            if (!text->empty()) return;
            char line[512];
            std::vsnprintf(line, sizeof(line), format, args);
            *text = line;
            while (!text->empty() && (text->back() == '\n' || text->back() == '\r')) text->pop_back();
        }
        static MHD_Result refuse(void *, struct MHD_Connection *, const char *, const char *, const char *, const char *, size_t *, void **)
        {
            return MHD_NO;
        }
    };
    reason.clear();
    std::vector<MHD_OptionItem> options;
    options.push_back({MHD_OPTION_EXTERNAL_LOGGER, reinterpret_cast<intptr_t>(&Log::collect), &reason});
    options.push_back({MHD_OPTION_HTTPS_MEM_KEY, 0, const_cast<char *>(pem.privateKey.c_str())});
    options.push_back({MHD_OPTION_HTTPS_MEM_CERT, 0, const_cast<char *>(pem.certificate.c_str())});
    if (with_password && pem.privateKeyPassword) {
        options.push_back({MHD_OPTION_HTTPS_KEY_PASSWORD, 0, const_cast<char *>(pem.privateKeyPassword->c_str())});
    }
    options.push_back({MHD_OPTION_END, 0, nullptr});
    struct MHD_Daemon *daemon = MHD_start_daemon(MHD_USE_TLS | MHD_USE_NO_LISTEN_SOCKET | MHD_USE_ERROR_LOG, 0, nullptr, nullptr, &Log::refuse, nullptr,
                                                 MHD_OPTION_ARRAY, options.data(), MHD_OPTION_END);
    if (!daemon) return false;
    MHD_stop_daemon(daemon);
    reason.clear();
    return true;
}

/** Check, before the server is started, that a server given \p files can start with them: both files are readable, regular, not empty and
 * accepted by the TLS library together (tlsLibraryTakes()). \p error says what is wrong when it returns false. \p warning is set when the
 * server starts all the same but a setting is without effect: a password for a private key that is not encrypted. */
inline bool checkTlsFiles(const TlsFiles &files, std::string &error, std::string &warning)
{
    warning.clear();
    const std::pair<const std::string &, const char *> named[] = {{files.certificate, "certificate"}, {files.privateKey, "private key"}};
    for (const auto &[path, what] : named) {
        std::error_code ignored;
        if (std::filesystem::is_directory(path, ignored)) {
            error = std::string("the TLS ") + what + " file \"" + path + "\" is a directory";
            return false;
        }
    }
    TlsPem pem;
    if (!loadTlsPem(files, pem, error)) return false;
    std::string reason;
    if (!tlsLibraryTakes(pem, true, reason)) {
        error = "the TLS library refused the certificate \"" + files.certificate + "\" with the private key \"" + files.privateKey + "\"" +
                (files.privateKeyPassword ? " and the configured password" : "") + (reason.empty() ? "" : ": " + reason);
        return false;
    }
    std::string ignored;
    if (files.privateKeyPassword && tlsLibraryTakes(pem, false, ignored)) {
        warning = "a password is configured for the TLS private key \"" + files.privateKey + "\", which is not encrypted; the password is not used";
    }
    return true;
}

/** What is wrong with \p path as a file of CA certificates, or an empty string when nothing is: "cannot be read", "is a directory" or
 * "holds no certificate in PEM form" (no block "-----BEGIN CERTIFICATE-----" to "-----END CERTIFICATE-----" with base64 text between). The
 * certificates themselves are the TLS library's to read; this finds a file that cannot hold any. */
inline std::string caFileProblem(const std::string &path)
{
    std::error_code ignored;
    if (std::filesystem::is_directory(path, ignored)) return "is a directory";
    std::ifstream in(path, std::ios::binary);
    if (!in) return "cannot be read";
    auto trimmed = [](std::string line) {
        const auto first = line.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) return std::string();
        return line.substr(first, line.find_last_not_of(" \t\r\n") - first + 1);
    };
    auto is_label = [](const std::string &line, const char *edge) {
        const std::string head(std::string("-----") + edge + " ");
        const std::string tail("CERTIFICATE-----");
        return line.size() >= head.size() + tail.size() && line.compare(0, head.size(), head) == 0 &&
               line.compare(line.size() - tail.size(), tail.size(), tail) == 0 && line.find("REQUEST") == std::string::npos;
    };
    std::string line;
    bool inside = false;
    std::size_t body = 0;
    while (std::getline(in, line)) {
        line = trimmed(line);
        if (!inside) {
            inside = is_label(line, "BEGIN");
            body = 0;
        } else if (is_label(line, "END")) {
            if (body > 0) return std::string();
            inside = false;
        } else if (line.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") == std::string::npos) {
            body += line.size();
        } else {
            inside = false;
        }
    }
    return "holds no certificate in PEM form";
}

/** Start a libmicrohttpd daemon on \p address, with TLS when \p tls is given (which has to stay alive as long as the daemon runs).
 * \return the daemon, or null: the address could not be used or, with TLS, the TLS library refused the certificate or the key. */
inline struct MHD_Daemon *startMhdDaemon(unsigned int flags, MHD_AccessHandlerCallback handler, void *handler_cls,
                                         const struct sockaddr *address, MHD_RequestCompletedCallback completed, void *completed_cls,
                                         const TlsPem *tls, unsigned connection_timeout_seconds = 0)
{
    std::vector<MHD_OptionItem> options;
    if (connection_timeout_seconds) options.push_back({MHD_OPTION_CONNECTION_TIMEOUT, static_cast<intptr_t>(connection_timeout_seconds), nullptr});
    if (completed) options.push_back({MHD_OPTION_NOTIFY_COMPLETED, reinterpret_cast<intptr_t>(completed), completed_cls});
    options.push_back({MHD_OPTION_SOCK_ADDR, 0, const_cast<struct sockaddr *>(address)});
    if (tls) {
        flags |= MHD_USE_TLS;
        options.push_back({MHD_OPTION_HTTPS_MEM_KEY, 0, const_cast<char *>(tls->privateKey.c_str())});
        options.push_back({MHD_OPTION_HTTPS_MEM_CERT, 0, const_cast<char *>(tls->certificate.c_str())});
        if (tls->privateKeyPassword) {
            options.push_back({MHD_OPTION_HTTPS_KEY_PASSWORD, 0, const_cast<char *>(tls->privateKeyPassword->c_str())});
        }
    }
    options.push_back({MHD_OPTION_END, 0, nullptr});
    return MHD_start_daemon(flags, 0, nullptr, nullptr, handler, handler_cls, MHD_OPTION_ARRAY, options.data(), MHD_OPTION_END);
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_TLS_DAEMON_HH */
