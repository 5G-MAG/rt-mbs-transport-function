/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: availability times of the objects of a segment stream, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases 45b011288537 (the availability start time) and 20cb20d979e8 (the availability end time), ProjectTrackers #279, for the segment
 * streaming operating mode of the Object Distribution Method.
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “This value is determined for each object based on an availability start time at the point of ingest (i.e. reception of first byte of the object) combined with a configured distribution offset.”
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “This value is determined for each object based on an availability start time at the point of ingest (i.e. reception of first byte of the object) combined with a configured clean-up time.”
 *
 * What is covered: the times that an ingested object gets (availabilityTimesAtIngest()), the time that the first byte of a response is
 * received (Curl::getFirstByteTime(), against a local HTTP server that is slow to answer), and the two settings, which the configuration
 * keys mbstf.manifestHandler.distributionOffset and mbstf.manifestHandler.cleanUpTime give. The specification does not say where the
 * offset and the clean-up time are configured, so they are settings of the MBSTF; none is an offset of zero and no end of availability.
 * An object whose availability a presentation manifest gives (the DASH MPD) is dated with the offset from that time if it is later than the first
 * byte, and with the clean-up time from the first byte; without the settings it keeps the times of the manifest (case 37ae5c4c16e8 and the
 * DASH handler are in test_45b011288537_20cb20d979e8_37ae5c4c16e8_dash_availability_times.cc).
 *
 * With --old-behaviour the stand-in of the code before these cases is used: the item's own times alone, no first-byte time and the two
 * keys ignored, to show that the checks fail then.
 */

#include <microhttpd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <map>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>

#include "ogs-app.h"
#include "ogs-core.h"

#include "common.hh"
#include "Context.hh"
#include "Curl.hh"
#include "Open5GSYamlDocument.hh"
#include "Open5GSYamlIter.hh"
#include "PullObjectIngester.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;

MBSTF_NAMESPACE_START
struct ContextTestAccess {
    static void parseManifestHandler(Context &context, Open5GSYamlIter &entry)
    {
        context.parseManifestHandlerGlobals("manifestHandler", entry);
    }
};
MBSTF_NAMESPACE_STOP

static int g_pass = 0;
static int g_fail = 0;
static bool g_old_behaviour = false;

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

using time_type = PullObjectIngester::time_type;
using times_type = std::pair<std::optional<time_type>, std::optional<time_type>>;

/* The code before the cases: the times of the item are the times of the object. */
static times_type times_at_ingest(const PullObjectIngester::IngestItem &item, const time_type &first_byte)
{
    if (g_old_behaviour) return std::make_pair(item.availabilityStartTime(), item.availabilityEndTime());
    return PullObjectIngester::availabilityTimesAtIngest(item, first_byte);
}

static void the_times_are_worked_out_from_the_first_byte()
{
    const time_type first_byte = std::chrono::system_clock::now() - 3s;

    PullObjectIngester::IngestItem item("obj1", "http://127.0.0.1/seg1.m4s", "acq1");
    item.distributionOffset(2000ms).cleanUpTime(300000ms);
    auto [start, end] = times_at_ingest(item, first_byte);
    check(start && *start == first_byte + 2s, "the availability start time is the reception of the first byte plus the distribution offset");
    check(end && *end == first_byte + 300s, "the availability end time is the reception of the first byte plus the clean-up time");
    check(start && end && *start < *end, "the object is available before it is no longer available");

    PullObjectIngester::IngestItem zero_offset("obj2", "http://127.0.0.1/seg2.m4s", "acq2");
    zero_offset.distributionOffset(0ms);
    auto [start0, end0] = times_at_ingest(zero_offset, first_byte);
    check(start0 && *start0 == first_byte, "an offset of zero makes the object available from the reception of the first byte");
    check(!end0, "an item without a clean-up time leaves the object without an end of availability");

    PullObjectIngester::IngestItem only_clean_up("obj3", "http://127.0.0.1/seg3.m4s", "acq3");
    only_clean_up.cleanUpTime(60000ms);
    auto [start1, end1] = times_at_ingest(only_clean_up, first_byte);
    check(!start1, "an item without a distribution offset has no availability start time of its own and the object has none");
    check(end1 && *end1 == first_byte + 60s, "and its clean-up time still gives the end of availability");

    PullObjectIngester::IngestItem none("obj4", "http://127.0.0.1/seg4.m4s", "acq4");
    auto [start2, end2] = times_at_ingest(none, first_byte);
    check(!start2 && !end2, "an item with neither keeps the object without availability times");
}

static void a_presentation_manifest_gives_the_base_of_the_offset()
{
    const time_type first_byte = std::chrono::system_clock::now();
    const time_type mpd_start = first_byte + 20s;
    const time_type mpd_end = first_byte + 500s;

    PullObjectIngester::IngestItem item("obj5", "http://127.0.0.1/seg5.m4s", "acq5", std::nullopt, std::nullopt, std::nullopt, false, false,
                                        false, mpd_start, mpd_end);
    item.distributionOffset(2000ms).cleanUpTime(300000ms);
    auto [start, end] = times_at_ingest(item, first_byte);
    check(start && *start == mpd_start + 2s, "the availability start time that the DASH MPD gives is the base of the distribution offset when it is later than the first byte");
    check(end && *end == first_byte + 300s, "the availability end time is the first byte plus the clean-up time, which is configured, and not the time that the DASH MPD gives");

    PullObjectIngester::IngestItem dash_only("obj6", "http://127.0.0.1/seg6.m4s", "acq6", std::nullopt, std::nullopt, std::nullopt, false, false,
                                             false, mpd_start, std::nullopt);
    auto [start3, end3] = times_at_ingest(dash_only, first_byte);
    check(start3 && *start3 == mpd_start && !end3, "an item of a DASH MPD without the settings and without an availability end time keeps the start time of the MPD and has no end");
}

static void copies_of_an_item_keep_the_settings()
{
    PullObjectIngester::IngestItem item("obj7", "http://127.0.0.1/seg7.m4s", "acq7");
    item.distributionOffset(1500ms).cleanUpTime(90000ms);
    PullObjectIngester::IngestItem copy(item);
    PullObjectIngester::IngestItem moved(std::move(copy));
    check(moved.distributionOffset() && *moved.distributionOffset() == 1500ms && moved.cleanUpTime() && *moved.cleanUpTime() == 90000ms,
          "an ingest item that is copied and moved, as the ingest list does, keeps the distribution offset and the clean-up time");
}

/* ---- the first byte ---- */

struct SlowBody {
    int sent = 0;
};

static ssize_t slow_body(void *cls, uint64_t, char *buf, size_t max)
{
    SlowBody *state = static_cast<SlowBody *>(cls);
    if (state->sent == 0) {
        state->sent = 1;
        std::memcpy(buf, "first-", 6);
        return 6;
    }
    if (state->sent == 1) {
        std::this_thread::sleep_for(700ms);
        state->sent = 2;
        std::memcpy(buf, "second", 6);
        return 6;
    }
    return MHD_CONTENT_READER_END_OF_STREAM;
}

static void free_slow_body(void *cls)
{
    delete static_cast<SlowBody *>(cls);
}

/* /late answers after 500 ms; /slow answers at once but sends the end of its body 700 ms later. */
static MHD_Result handler(void *, struct MHD_Connection *connection, const char *url, const char *, const char *, const char *, size_t *, void **)
{
    const std::string path(url);
    struct MHD_Response *response = nullptr;
    if (path == "/slow") {
        response = MHD_create_response_from_callback(MHD_SIZE_UNKNOWN, 64, slow_body, new SlowBody, free_slow_body);
    } else {
        if (path == "/late") std::this_thread::sleep_for(500ms);
        static const char body[] = "ok";
        response = MHD_create_response_from_buffer(sizeof(body) - 1, const_cast<char *>(body), MHD_RESPMEM_PERSISTENT);
    }
    const MHD_Result result = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    return result;
}

static struct MHD_Daemon *startOnFreePort(unsigned short first, unsigned short &port)
{
    for (unsigned short candidate = first; candidate < first + 100; candidate++) {
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(candidate);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        struct MHD_Daemon *daemon = MHD_start_daemon(MHD_USE_SELECT_INTERNALLY | MHD_USE_THREAD_PER_CONNECTION, candidate, nullptr, nullptr, handler,
                                                     nullptr, MHD_OPTION_SOCK_ADDR, reinterpret_cast<const struct sockaddr *>(&addr), MHD_OPTION_END);
        if (daemon) { port = candidate; return daemon; }
    }
    port = 0;
    return nullptr;
}

static std::optional<std::chrono::system_clock::time_point> first_byte_time(const Curl &curl)
{
    if (g_old_behaviour) return std::nullopt;
    return curl.getFirstByteTime();
}

static void the_first_byte_is_when_the_response_starts()
{
    const unsigned short base = 31000 + static_cast<unsigned short>(::getpid() % 2000);
    unsigned short port = 0;
    struct MHD_Daemon *daemon = startOnFreePort(base, port);
    check(daemon != nullptr, "an HTTP server starts on the loopback address");
    if (!daemon) return;

    const std::string origin = "http://127.0.0.1:" + std::to_string(port);
    Curl curl;

    check(!first_byte_time(curl).has_value() || g_old_behaviour, "before any request there is no first byte time");

    auto before = std::chrono::system_clock::now();
    const auto result = curl.get(origin + "/late", 5s);
    auto after = std::chrono::system_clock::now();
    auto first_byte = first_byte_time(curl);
    check(result == 2, "the response of the slow origin is received");
    check(first_byte.has_value(), "the first byte time of a received response is known");
    if (first_byte) {
        check(*first_byte >= before + 400ms, "the first byte is received after the origin has answered, and not when the request is started");
        check(*first_byte <= after, "and no later than the end of the request");
    }

    before = std::chrono::system_clock::now();
    const auto slow_result = curl.get(origin + "/slow", 5s);
    after = std::chrono::system_clock::now();
    first_byte = first_byte_time(curl);
    check(slow_result == 12, "the response with the slow end of its body is received");
    check(first_byte.has_value(), "and its first byte time is known");
    if (first_byte) {
        check(*first_byte <= before + 500ms, "the first byte is the start of the response and not the end of the body, which comes 700 ms later");
        check(after - before >= 600ms, "(the body did take its time)");
    }

    MHD_stop_daemon(daemon);
}

/* ---- the settings ---- */

static const char *const YAML_TEXT =
    "logger:\n"
    "  level: warn\n"
    "global:\n"
    "  max:\n"
    "    ue: 1024\n"
    "case_both:\n"
    "  manifestHandler:\n"
    "    distributionOffset: 2s\n"
    "    cleanUpTime: 5m\n"
    "case_milliseconds:\n"
    "  manifestHandler:\n"
    "    distributionOffset: 1500ms\n"
    "case_neither:\n"
    "  manifestHandler:\n"
    "    manifestRepetitionRate: 1s\n"
    "case_negative_offset:\n"
    "  manifestHandler:\n"
    "    distributionOffset: -1s\n"
    "case_negative_clean_up:\n"
    "  manifestHandler:\n"
    "    cleanUpTime: -1ms\n"
    "case_not_a_duration:\n"
    "  manifestHandler:\n"
    "    cleanUpTime: soon\n";

struct Settings {
    bool rejected = false;
    std::optional<std::chrono::milliseconds> offset;
    std::optional<std::chrono::milliseconds> clean_up;
    std::optional<std::chrono::milliseconds> repetition;
};

static Settings read_case(Open5GSYamlIter &section)
{
    Context context;
    Settings settings;
    while (section.next()) {
        if (std::string(section.key()) != "manifestHandler") continue;
        Open5GSYamlIter entry(section);
        try {
            ContextTestAccess::parseManifestHandler(context, entry);
        } catch (const std::out_of_range &) {
            settings.rejected = true;
        }
    }
    if (!g_old_behaviour) {
        settings.offset = context.manifestGlobals.distributionOffset;
        settings.clean_up = context.manifestGlobals.cleanUpTime;
    }
    settings.repetition = context.manifestGlobals.manifestRepetitionRate;
    return settings;
}

static void the_settings_are_read()
{
    Open5GSYamlDocument document(ogs_app()->document);
    Open5GSYamlIter root(document);
    std::map<std::string, Settings> cases;
    while (root.next()) {
        const std::string name(root.key());
        if (name.rfind("case_", 0) != 0) continue;
        Open5GSYamlIter section(root);
        cases[name] = read_case(section);
    }
    check(cases.size() == 6, "the six cases are read");

    {
        const Settings &s = cases["case_both"];
        check(!s.rejected && s.offset && *s.offset == 2000ms, "mbstf.manifestHandler.distributionOffset is read as a duration");
        check(!s.rejected && s.clean_up && *s.clean_up == 300000ms, "mbstf.manifestHandler.cleanUpTime is read as a duration");
    }
    {
        const Settings &s = cases["case_milliseconds"];
        check(s.offset && *s.offset == 1500ms && !s.clean_up, "a duration in milliseconds is read, and a clean-up time that is not set stays unset");
    }
    {
        const Settings &s = cases["case_neither"];
        check(!s.offset && !s.clean_up && s.repetition && *s.repetition == 1000ms,
              "without them the settings are unset, which is an offset of zero and no end of availability, and the other manifest handler settings are read");
    }
    check(cases["case_negative_offset"].rejected, "a negative distribution offset is refused");
    check(cases["case_negative_clean_up"].rejected, "a negative clean-up time is refused");
    check(cases["case_not_a_duration"].rejected, "a clean-up time that is not a duration is refused");
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;
    }
    char dir_template[] = "mbstf-availability-XXXXXX";
    const std::string dir(mkdtemp(dir_template));
    const std::string path = dir + "/mbstf.yaml";
    { std::ofstream out(path); out << YAML_TEXT; }
    const char *app_argv[] = {"test_streaming_availability_times", "-c", path.c_str(), nullptr};
    ogs_app_initialize("1.0.0", path.c_str(), app_argv); // the application that the configuration and the log of the code under test belong to
    initialise_logging();

    the_times_are_worked_out_from_the_first_byte();
    a_presentation_manifest_gives_the_base_of_the_offset();
    copies_of_an_item_keep_the_settings();
    the_first_byte_is_when_the_response_starts();
    the_settings_are_read();
    ::unlink(path.c_str());
    ::rmdir(dir.c_str());
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
