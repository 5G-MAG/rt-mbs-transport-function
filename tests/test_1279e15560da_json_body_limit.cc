/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: size limit of the JSON body of a request, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Starts the real open5gs-mbstfd (its path is the first argument) and sends a POST to the collection of the Nmbstf-distsession API whose
 * JSON body is at the limit and one octet over it. The same rule is on the cards of the 5G-MAG project boards as case 1279e15560da
 * (ProjectTrackers #451, Distribution Session control in the MBSTF).
 *
 * TS 29.501 V19.5.0 clause 6.2: "The maximum size of the JSON body of any HTTP request/response shall not exceed 16 million octets before compression is applied, if any."
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: "MAX_JSON_SIZE_EXCEEDED | 413 Content Too Large | The request is rejected because the JSON payload size exceeds the allowed maximum size (see clause 6.2 of TS 29.501 [5])."
 *
 * The MBSTF took a request of any size to the JSON parser, because its limit was an option that no configuration key set. The body that is over
 * the limit is refused with 413 and a ProblemDetails whose cause is MAX_JSON_SIZE_EXCEEDED; a body of exactly 16 million octets is not over it
 * and is refused, as it is not a Distribution Session, for what it is (400).
 */

#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <curl/curl.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <regex>
#include <string>
#include <thread>

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) {
        g_pass++;
        std::printf("INFO: %s passed.\n", what.c_str());
    } else {
        g_fail++;
        std::printf("ERROR: %s failed.\n", what.c_str());
    }
}

static std::string g_dir;

static std::string writeFile(const std::string &name, const std::string &text)
{
    const std::string path = g_dir + "/" + name;
    std::ofstream out(path, std::ios::binary);
    out << text;
    return path;
}

/* A port that nothing listens on at the moment. */
static unsigned freePort()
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
};

static size_t onBody(char *buffer, size_t size, size_t count, void *userdata)
{
    static_cast<Reply *>(userdata)->body.append(buffer, size * count);
    return size * count;
}

static Reply post(const std::string &url, const std::string &body)
{
    Reply reply;
    CURL *curl = curl_easy_init();
    if (!curl) return reply;
    struct curl_slist *headers = curl_slist_append(nullptr, "Content-Type: application/json");
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);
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
    Daemon(const std::string &daemon, const std::string &config_text, const std::string &name)
    {
        const std::string config = writeFile(name + ".yaml", config_text);
        const std::string log = g_dir + "/" + name + ".log";
        m_pid = fork();
        if (m_pid == 0) {
            const int fd = open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            dup2(fd, 1);
            dup2(fd, 2);
            execl(daemon.c_str(), daemon.c_str(), "-c", config.c_str(), static_cast<char *>(nullptr));
            _exit(127);
        }
    }
    ~Daemon()
    {
        if (m_pid <= 0) return;
        kill(m_pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 100 && waitpid(m_pid, &status, WNOHANG) != m_pid; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (waitpid(m_pid, &status, WNOHANG) == 0) { kill(m_pid, SIGKILL); waitpid(m_pid, &status, 0); }
    }

private:
    pid_t m_pid = -1;
};

static const char *const API_HOST = "127.0.0.2";

static std::string configuration(unsigned api_port)
{
    return "logger:\n  level: info\n"
           "global:\n"
           "mbstf:\n"
           "  sbi:\n    server:\n      - address: 127.0.0.1\n        port: " + std::to_string(freePort()) + "\n"
           "    client:\n      nrf:\n        - uri: http://127.0.0.1:" + std::to_string(freePort()) + "\n"
           "  distSessionAPI:\n    - addr: " + API_HOST + "\n      port: " + std::to_string(api_port) + "\n";
}

/* A JSON body of exactly the size given, which is a valid JSON document but not a create request of a Distribution Session. */
static std::string jsonBodyOfSize(size_t size)
{
    const std::string head = R"({"padding": ")";
    const std::string tail = R"("})";
    return head + std::string(size - head.size() - tail.size(), 'a') + tail;
}

static bool causeIs(const Reply &reply, const std::string &cause)
{
    return std::regex_search(reply.body, std::regex("\"cause\"\\s*:\\s*\"" + cause + "\""));
}

static void case_1279e15560da_a_json_body_over_16_million_octets_is_refused_with_413(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port), "limit");
    const std::string url = std::string("http://") + API_HOST + ":" + std::to_string(api_port) + "/nmbstf-distsession/v1/dist-sessions";

    /* waits for the daemon to answer at start-up, with a body that is far from the limit */
    Reply small;
    for (int attempt = 0; attempt < 100 && !small.answered; attempt++) {
        small = post(url, R"({"padding": "a"})");
        if (!small.answered) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    check(small.answered && small.status == 400, "a small body that is not a Distribution Session is refused for what it is (400, got " + std::to_string(small.status) + ")");

    const Reply at_limit = post(url, jsonBodyOfSize(16000000));
    check(at_limit.answered && at_limit.status == 400, "a body of exactly 16 million octets is not over the limit (400, got " + std::to_string(at_limit.status) + ")");

    const Reply over = post(url, jsonBodyOfSize(16000001));
    check(over.answered && over.status == 413, "a body of 16 million and one octets is refused with 413 (got " + std::to_string(over.status) + ")");
    const bool cause = causeIs(over, "MAX_JSON_SIZE_EXCEEDED");
    if (!cause) std::printf("      the answer: %s\n", over.body.substr(0, 300).c_str());
    check(cause, "the ProblemDetails of the 413 has the cause MAX_JSON_SIZE_EXCEEDED");
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-json-limit-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    case_1279e15560da_a_json_body_over_16_million_octets_is_refused_with_413(daemon);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
