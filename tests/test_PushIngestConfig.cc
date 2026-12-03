/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the mbstf.httpPushIngest entry, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers what Context::parseConfiguration() keeps of an mbstf.httpPushIngest entry: its address, its advertise name and its tls block.
 * The tls block makes the object push server HTTPS and nothing else (TS 26.517 V19.3.0 clause 8.2.1.3 makes the endpoint that the MBSTF exposes
 * at Nmb8 comply with clause 8.2.1.1: "TLS [24] shall be supported on these interfaces"), so a tls block, and the advertise name that goes with
 * it, belong to the entry whether or not it has an address: an entry without one is served on the wildcard address. The first entry is the one
 * that is used. The yaml of the cases is read by open5gs as the MBSTF's own configuration is, and each entry is given to parseConfiguration()
 * as parseConfig() gives it. The certificate paths are not read here. */

#include <format>

#include <arpa/inet.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <string>

#include "ogs-app.h"

#include "Context.hh"
#include "Open5GSYamlDocument.hh"
#include "Open5GSYamlIter.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;

MBSTF_NAMESPACE_START
struct ContextTestAccess {
    static void parseEntry(Context &context, const char *key, Open5GSYamlIter &entry)
    {
        std::string pc_key(key);
        context.parseConfiguration(pc_key, entry);
    }
};
MBSTF_NAMESPACE_STOP

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) { g_pass++; std::printf("INFO: %s passed.\n", what.c_str()); }
    else    { g_fail++; std::printf("ERROR: %s failed.\n", what.c_str()); }
}

/* Each top-level key is one case: the mbstf.httpPushIngest section of a configuration. */
static const char *const YAML_TEXT =
    "logger:\n"
    "  level: warn\n"
    "global:\n"
    "  max:\n"
    "    ue: 1024\n"
    "case_address_tls_advertise:\n"
    "  httpPushIngest:\n"
    "    - addr: 127.0.0.2\n"
    "      port: 0\n"
    "      advertise: push.example\n"
    "      tls:\n"
    "        pem: /nonexistent/a.crt\n"
    "        key: /nonexistent/a.key\n"
    "        password: secret\n"
    "case_no_address_tls_advertise:\n"
    "  httpPushIngest:\n"
    "    - port: 0\n"
    "      advertise: push.example\n"
    "      tls:\n"
    "        pem: /nonexistent/b.crt\n"
    "        key: /nonexistent/b.key\n"
    "case_no_address_tls_without_a_file:\n"
    "  httpPushIngest:\n"
    "    - port: 0\n"
    "      tls:\n"
    "        pem: /nonexistent/c.crt\n"
    "case_no_address_no_tls:\n"
    "  httpPushIngest:\n"
    "    - port: 0\n"
    "case_address_only:\n"
    "  httpPushIngest:\n"
    "    - addr: 127.0.0.3\n"
    "      port: 0\n"
    "case_two_entries_first_without_address:\n"
    "  httpPushIngest:\n"
    "    - port: 0\n"
    "      tls:\n"
    "        pem: /nonexistent/d.crt\n"
    "        key: /nonexistent/d.key\n"
    "    - addr: 127.0.0.4\n"
    "      port: 0\n"
    "case_two_entries_first_with_address:\n"
    "  httpPushIngest:\n"
    "    - addr: 127.0.0.5\n"
    "      port: 0\n"
    "    - addr: 127.0.0.6\n"
    "      port: 0\n"
    "      tls:\n"
    "        pem: /nonexistent/e.crt\n"
    "        key: /nonexistent/e.key\n";

struct State {
    bool has_address = false;
    std::string address;
    bool has_tls = false;
    std::string certificate, key;
    bool has_password = false;
    bool has_advertise = false;
    std::string advertise;
};

static std::string addressText(const struct sockaddr_storage &ss)
{
    char host[64] = "?";
    inet_ntop(AF_INET, &reinterpret_cast<const struct sockaddr_in *>(&ss)->sin_addr, host, sizeof(host));
    return host;
}

/* What the entries of one case leave in a Context. */
static State readCase(Open5GSYamlIter &section)
{
    Context context;
    while (section.next()) {
        if (std::string(section.key()) != "httpPushIngest") continue;
        Open5GSYamlIter entries(section);
        do {
            if (entries.type() == YAML_SEQUENCE_NODE) {
                if (!entries.next()) break;
                Open5GSYamlIter entry(entries);
                ContextTestAccess::parseEntry(context, "httpPushIngest", entry);
            }
        } while (entries.type() == YAML_SEQUENCE_NODE);
    }
    State state;
    const auto &push = context.pushIngest;
    if (push.address) { state.has_address = true; state.address = addressText(*push.address); }
    if (push.tls) {
        state.has_tls = true;
        state.certificate = push.tls->certificate;
        state.key = push.tls->privateKey;
        state.has_password = push.tls->privateKeyPassword.has_value();
    }
    if (push.advertise) { state.has_advertise = true; state.advertise = *push.advertise; }
    return state;
}

int main()
{
    char dir_template[] = "/tmp/mbstf-pushcfg-XXXXXX";
    const std::string dir(mkdtemp(dir_template));
    const std::string path = dir + "/mbstf.yaml";
    { std::ofstream out(path); out << YAML_TEXT; }

    const char *argv[] = {"test_PushIngestConfig", "-c", path.c_str(), nullptr};
    ogs_app_initialize("1.0.0", path.c_str(), argv);
    initialise_logging(); // the log domain that the warnings of the parse are written under, as App::App() makes it

    Open5GSYamlDocument document(ogs_app()->document);
    Open5GSYamlIter root(document);
    std::map<std::string, State> cases;
    while (root.next()) {
        const std::string name(root.key());
        if (name.rfind("case_", 0) != 0) continue;
        Open5GSYamlIter section(root);
        cases[name] = readCase(section);
    }
    check(cases.size() == 7, "the seven cases are read");

    {
        const State &s = cases["case_address_tls_advertise"];
        check(s.has_address && s.address == "127.0.0.2" && s.has_tls && s.certificate == "/nonexistent/a.crt" && s.key == "/nonexistent/a.key" &&
              s.has_password && s.has_advertise && s.advertise == "push.example",
              "an entry with an address keeps the address, the tls block with its password and the advertise name");
    }
    {
        const State &s = cases["case_no_address_tls_advertise"];
        check(!s.has_address, "an entry without an address has no address, and so listens on the wildcard address");
        check(s.has_tls && s.certificate == "/nonexistent/b.crt" && s.key == "/nonexistent/b.key" && !s.has_password,
              "but it keeps its tls block, so that its server is HTTPS and not cleartext");
        check(s.has_advertise && s.advertise == "push.example", "and its advertise name");
    }
    {
        const State &s = cases["case_no_address_tls_without_a_file"];
        check(s.has_tls && s.certificate == "/nonexistent/c.crt" && s.key.empty(),
              "an entry without an address whose tls block lacks a file keeps the block, so that the server refuses to start rather than serve cleartext");
    }
    {
        const State &s = cases["case_no_address_no_tls"];
        check(!s.has_address && !s.has_tls && !s.has_advertise, "an entry without an address and without a tls block keeps nothing: cleartext on the wildcard address");
    }
    {
        const State &s = cases["case_address_only"];
        check(s.has_address && s.address == "127.0.0.3" && !s.has_tls && !s.has_advertise, "an entry with an address alone keeps the address and no tls block");
    }
    {
        const State &s = cases["case_two_entries_first_without_address"];
        check(!s.has_address && s.has_tls && s.certificate == "/nonexistent/d.crt",
              "of two entries the first is used whole: its tls block stays and the address of the second is not taken");
    }
    {
        const State &s = cases["case_two_entries_first_with_address"];
        check(s.has_address && s.address == "127.0.0.5" && !s.has_tls, "of two entries with an address the first is used, and the tls block of the second is not taken");
    }

    ::unlink(path.c_str());
    ::rmdir(dir.c_str());

    std::printf("Test: PushIngestConfig Pass: %d Fail: %d\n", g_pass, g_fail);
    return g_fail == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
