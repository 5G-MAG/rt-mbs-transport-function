#ifndef MBSTF_TLS_DAEMON_HH
#define MBSTF_TLS_DAEMON_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: libmicrohttpd daemons, with TLS when a certificate is given
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

#include <microhttpd.h>

#include <sys/socket.h>

#include <cstdint>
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

/** Start a libmicrohttpd daemon on \p address, with TLS when \p tls is given (which has to stay alive as long as the daemon runs).
 * \return the daemon, or null: the address could not be used or, with TLS, the TLS library refused the certificate or the key. */
inline struct MHD_Daemon *startMhdDaemon(unsigned int flags, MHD_AccessHandlerCallback handler, void *handler_cls,
                                         const struct sockaddr *address, MHD_RequestCompletedCallback completed, void *completed_cls,
                                         const TlsPem *tls)
{
    std::vector<MHD_OptionItem> options;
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
