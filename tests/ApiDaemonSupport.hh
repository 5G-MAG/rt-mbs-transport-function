#ifndef _MBS_TF_TESTS_API_DAEMON_SUPPORT_HH_
#define _MBS_TF_TESTS_API_DAEMON_SUPPORT_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: what the tests of the Nmbstf-distsession API of the daemon have in common
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* The tests that start the real open5gs-mbstfd (its path is the first argument) on a configuration of their own and ask its Nmbstf-distsession API over
 * HTTP/2 share this: the counting of checks, a free port, an HTTP/2 request with the headers of the reply, the daemon as a process that is stopped at the end,
 * the configuration that puts the API on a port, and a Distribution Session that is not active (so that it asks nothing of the network). */

#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <curl/curl.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <regex>
#include <string>
#include <thread>
#include <vector>

using namespace std::literals;

namespace apitest {

inline int g_pass = 0;
inline int g_fail = 0;
inline std::string g_dir;

inline void check(bool ok, const std::string &what)
{
    if (ok) {
        g_pass++;
        std::printf("INFO: %s passed.\n", what.c_str());
    } else {
        g_fail++;
        std::printf("ERROR: %s failed.\n", what.c_str());
    }
}

inline std::string writeFile(const std::string &name, const std::string &text)
{
    const std::string path = g_dir + "/" + name;
    std::ofstream out(path, std::ios::binary);
    out << text;
    return path;
}

/* A port that nothing listens on at the moment. */
inline unsigned freePort()
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a{};
    a.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    bind(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
    socklen_t len = sizeof(a);
    getsockname(fd, reinterpret_cast<struct sockaddr *>(&a), &len);
    close(fd);
    return ntohs(a.sin_port);
}

struct Reply {
    bool answered = false;
    long status = 0;
    std::string body;
    std::map<std::string, std::string> headers; /* names in lower case */

    std::string header(const std::string &name) const
    {
        const auto it = headers.find(name);
        return it == headers.end() ? std::string() : it->second;
    }
};

inline size_t onBody(char *buffer, size_t size, size_t count, void *userdata)
{
    static_cast<Reply *>(userdata)->body.append(buffer, size * count);
    return size * count;
}

inline size_t onHeader(char *buffer, size_t size, size_t count, void *userdata)
{
    const std::string line(buffer, size * count);
    const size_t colon = line.find(':');
    if (colon != std::string::npos) {
        std::string name(line.substr(0, colon)), value(line.substr(colon + 1));
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(value.begin());
        while (!value.empty() && (value.back() == '\r' || value.back() == '\n' || value.back() == ' ')) value.pop_back();
        static_cast<Reply *>(userdata)->headers[name] = value;
    }
    return size * count;
}

/* An HTTP/2 request (prior knowledge, or HTTP/1.1 when \p http2 is false). The content type is that of the body, and an empty one sends none; fields are further header
 * fields, each as "Name: value". */
inline Reply request(const std::string &method, const std::string &url, const std::string &body = std::string(),
                     const std::vector<std::string> &fields = {}, const std::string &content_type = "application/json", bool http2 = true)
{
    Reply reply;
    CURL *curl = curl_easy_init();
    if (!curl) return reply;
    struct curl_slist *headers = nullptr;
    if (!body.empty()) headers = curl_slist_append(headers, content_type.empty() ? "Content-Type:" : ("Content-Type: " + content_type).c_str());
    for (const std::string &field : fields) headers = curl_slist_append(headers, field.c_str());
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (!body.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    }
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    if (http2) curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, onHeader);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &reply);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    if (curl_easy_perform(curl) == CURLE_OK) {
        reply.answered = true;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &reply.status);
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return reply;
}

/* The daemon, started on a configuration and stopped at the end. */
class Daemon {
public:
    Daemon(const std::string &daemon, const std::string &config_text, const std::string &name) : m_log(g_dir + "/" + name + ".log")
    {
        const std::string config = writeFile(name + ".yaml", config_text);
        m_pid = fork();
        if (m_pid == 0) {
            const int fd = open(m_log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            dup2(fd, 1);
            dup2(fd, 2);
            execl(daemon.c_str(), daemon.c_str(), "-c", config.c_str(), static_cast<char *>(nullptr));
            _exit(127);
        }
    }
    Daemon(const Daemon &) = delete;
    Daemon &operator=(const Daemon &) = delete;
    ~Daemon()
    {
        if (m_pid <= 0) return;
        kill(m_pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 100 && waitpid(m_pid, &status, WNOHANG) != m_pid; i++) std::this_thread::sleep_for(100ms);
        if (waitpid(m_pid, &status, WNOHANG) == 0) { kill(m_pid, SIGKILL); waitpid(m_pid, &status, 0); }
    }
    /* Whether the daemon has stopped by itself within the time. */
    bool stoppedWithin(std::chrono::milliseconds time)
    {
        int status = 0;
        const auto until = std::chrono::steady_clock::now() + time;
        while (std::chrono::steady_clock::now() < until) {
            if (waitpid(m_pid, &status, WNOHANG) == m_pid) { m_pid = -1; return true; }
            std::this_thread::sleep_for(100ms);
        }
        return false;
    }
    /* What the daemon wrote to its log. */
    std::string log() const
    {
        std::ifstream in(m_log);
        return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }

private:
    pid_t m_pid = -1;
    std::string m_log;
};

inline const char *const API_HOST = "127.0.0.2";

/* The configuration that puts the API on a port; settings go under mbstf: and are indented with two blanks. */
inline std::string configuration(unsigned api_port, const std::string &settings)
{
    return "logger:\n  level: info\n"
           "global:\n"
           "mbstf:\n"
           "  sbi:\n    server:\n      - address: 127.0.0.1\n        port: " + std::to_string(freePort()) + "\n"
           "    client:\n      nrf:\n        - uri: http://127.0.0.1:" + std::to_string(freePort()) + "\n"
           "  distSessionAPI:\n    - addr: " + API_HOST + "\n      port: " + std::to_string(api_port) + "\n" + settings;
}

inline std::string base(unsigned api_port)
{
    return std::string("http://") + API_HOST + ":" + std::to_string(api_port) + "/nmbstf-distsession/v1/dist-sessions";
}

/* A Distribution Session that is not active, so that it asks nothing of the network. */
inline std::string session(const std::string &id)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://origin.example/live/", "objAcquisitionIdsPull": ["master.m3u8"]}}})";
}

inline bool causeIs(const Reply &reply, const std::string &cause)
{
    return std::regex_search(reply.body, std::regex("\"cause\"\\s*:\\s*\"" + cause + "\""));
}

/* waits for the daemon to answer at start-up */
inline bool waitForDaemon(const std::string &url)
{
    for (int attempt = 0; attempt < 100; attempt++) {
        if (request("GET", url + "/00000000-0000-0000-0000-000000000000").answered) return true;
        std::this_thread::sleep_for(200ms);
    }
    return false;
}

inline bool makeTestDirectory(const char *pattern)
{
    char dir[64];
    std::snprintf(dir, sizeof(dir), "%s", pattern);
    if (!mkdtemp(dir)) return false;
    g_dir = dir;
    return true;
}

} /* namespace apitest */

#endif /* _MBS_TF_TESTS_API_DAEMON_SUPPORT_HH_ */
