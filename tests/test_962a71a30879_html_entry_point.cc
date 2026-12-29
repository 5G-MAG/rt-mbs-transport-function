/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: an HTML page as the entry point of a session, unit test
 ******************************************************************************/

/* Case 962a71a30879 for the segment streaming operating mode of the Object Distribution Method.
 *
 * TS 26.517 V19.3.0 clause 5.2.6A: “All resources that are directly or indirectly referenced in the Application Service Entry Point document of this metadata unit that are expected to be retrieved by HTTP GET shall be delivered by at least one of the MBS Distribution Sessions associated with the MBS User Service Description.”
 *
 * TS 26.502 V19.6.0 Table 6.1-1: “As a consequence, the referenced Application Service Entry Point document(s) and any ancillary object(s) referenced from these document(s) shall be ingested by the MBSTF and transmitted in the relevant MBS Distribution Session(s) associated with the MBS User Data Ingest Session in question according to an appropriate repetition pattern (see NOTE 2).”
 *
 * The MBSTF had handlers for a DASH MPD and an HLS playlist as Application Service Entry Point and none for an HTML page, so that the resources of a page were not ingested. What is covered: the reader of
 * the references of a page and of a style sheet (HtmlReferences.hh), the media types that give the HTML handler for a segment stream, and what the handler schedules for the ingest: the resources of the
 * page at once, the resources that a style sheet or a frame refers to when it has been ingested (the indirect references), all of them sent again with the page at the repetition rate, and what a new
 * version of the page no longer refers to dropped. The specification does not say which references are expected to be retrieved by HTTP GET: the choice is described in HtmlReferences.hh.
 *
 * With --old-behaviour the stand-in of the code before the case is used: there is no handler for an HTML page, so that none is made, to show that the checks fail then. The reader of the references is new
 * and is not part of the stand-in.
 */

#include <chrono>
#include <cstdio>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "DistributionSession.hh"
#include "HTMLManifestHandler.hh"
#include "HtmlReferences.hh"
#include "ManifestHandlerFactory.hh"
#include "ObjectController.hh"
#include "ObjectStore.hh"
#include "ObjectStreamingController.hh"
#include "PullObjectIngester.hh"
#include "openapi/model/ModelException.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using fiveg_mag_reftools::CJson;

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

/* ---- the reader ---- */

static const char *const SAMPLE_PAGE =
    "<!DOCTYPE html>\n"
    "<html><head>\n"
    "<base href=\"assets/\">\n"
    "<meta charset=\"utf-8\">\n"
    "<link rel=\"stylesheet\" href=\"site.css\">\n"
    "<link rel=\"shortcut icon\" href=\"favicon.ico\">\n"
    "<link rel=\"canonical\" href=\"https://example.org/page\">\n"
    "<link rel=\"alternate\" href=\"feed.xml\">\n"
    "<style>@import \"extra.css\"; body { background: url('bg.png') } /* url(commented.png) */</style>\n"
    "<script src=\"app.js\"></script>\n"
    "<script>var s = \"<img src='notatag.png'>\";</script>\n"
    "</head><body style=\"background-image:url(body.jpg)\">\n"
    "<!-- <img src=\"commented.png\"> -->\n"
    "<img src=\"logo.png\" srcset=\"logo-1x.png 1x, logo-2x.png 2x\">\n"
    "<a href=\"other.html\">next page</a>\n"
    "<video src=movie.mp4 poster='poster.jpg'><track src=\"subs.vtt\"></video>\n"
    "<iframe src=\"frame.html\"></iframe>\n"
    "<object data=\"chart.svg\"></object>\n"
    "<input type=\"image\" src=\"button.png\"><input type=\"text\" src=\"notanimage.png\">\n"
    "<img src=\"data:image/png;base64,AAAA\"><img src=\"#frag\"><img src=\"logo.png#again\"><img src=\"\">\n"
    "<script src='https://cdn.example/lib.js'></script>\n"
    "</body></html>\n";

static void the_reader_of_a_page()
{
    const auto page = htmlrefs::parseHtml(SAMPLE_PAGE);
    const std::vector<std::string> expected{"site.css", "favicon.ico", "extra.css", "bg.png", "app.js", "body.jpg", "logo.png", "logo-1x.png", "logo-2x.png", "movie.mp4",
                                            "poster.jpg", "subs.vtt", "frame.html", "chart.svg", "button.png", "https://cdn.example/lib.js"};
    check(page.references == expected, "the references of a page are the subresources that a browser fetches to render it, once each, in the order of the document (got " + std::to_string(page.references.size()) + ")");
    check(page.base && *page.base == "assets/", "and the base element is read");

    const auto none = htmlrefs::parseHtml("<p>text <a href=\"x.html\">link</a></p><link rel=\"canonical\" href=\"c.html\">");
    check(none.references.empty() && !none.base, "a page that refers to no resource has none (links to other pages are not resources of it)");
    check(htmlrefs::parseHtml("<img src=\"a.png\"><img src=\"b.png\"><img src=\"a.png\">").references == std::vector<std::string>({"a.png", "b.png"}), "a resource that is referred to twice is given once");
}

static void the_reader_of_a_style_sheet()
{
    const auto sheet = htmlrefs::parseCss("@import url(\"fonts.css\") screen;\n@import 'print.css';\n/* url(x.png) */\n.a { background: url(img/a.png) , url( \"img/b.png\" ); }\n"
                                          "@font-face { src: url(font.woff2) format(\"woff2\"), url(font.woff#iefix); }\n.c { background: url(data:image/png;base64,AAAA) }\n");
    const std::vector<std::string> expected{"fonts.css", "print.css", "img/a.png", "img/b.png", "font.woff2", "font.woff"};
    check(sheet.references == expected, "the resources of a style sheet are its imports and its url() values, not those of its comments or data: URLs, without fragments (got " + std::to_string(sheet.references.size()) + ")");
}

/* ---- the handler ---- */

class IdleController : public ObjectController {
public:
    IdleController(DistributionSession &session) : ObjectController(session) {};
    virtual ~IdleController() {};

    virtual void processEvent(Event &, SubscriptionService &) override {};
    virtual void reconfigurePushObjectIngester() override {};
    virtual void reconfigurePullObjectIngesters() override {};
    virtual void reconfigureObjectPackager() override {};
    virtual void flushPackagerQueue() override {};

protected:
    virtual void initPushObjectIngester() override {};
    virtual void initPullObjectIngesters() override {};
    virtual void setObjectPackager() override {};
    virtual void activateObjectPackager() override {};
    virtual void deactivateObjectPackager() override {};
};

static CJson streaming_request()
{
    return CJson::parse(R"({"distSession": {"distSessionId": "cab87e4b-01b1-4138-9018-7d30bcb1606e", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://origin.example/site/", "objAcquisitionIdsPull": ["index.html"]}}})");
}

static std::shared_ptr<ObjectStore::Object> object_of(const std::string &text, const std::string &url, const std::string &media_type = "text/html")
{
    ObjectStore::ObjectData data(text.begin(), text.end());
    ObjectStore::Metadata metadata(url, media_type, url, url, url, std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

static const std::string ORIGIN = "http://origin.example/site/";
static const std::string PAGE_URL = ORIGIN + "index.html";

static const char *const PAGE =
    "<html><head><link rel=\"stylesheet\" href=\"css/site.css\"><script src=\"js/app.js\"></script></head>"
    "<body><img src=\"/img/logo.png\"><iframe src=\"frames/side.html\"></iframe><a href=\"more.html\">more</a></body></html>";

/* What the ingest has been handed: the items that are due now, each marked as started as the ingest worker does, with how soon the next are due. */
struct Round {
    std::map<std::string, PullObjectIngester::IngestItem> items;
    std::optional<double> next_in;   ///< seconds until the next items are due, if any are
};

static Round take_due(ManifestHandler &handler)
{
    Round round;
    const auto now = std::chrono::system_clock::now();
    for (int i = 0; i < 10; i++) {
        auto next = handler.nextIngestItems();
        if (next.second.empty()) { round.next_in = std::nullopt; return round; }
        const double wait = std::chrono::duration<double>(next.first - now).count();
        if (wait > 0.2) { round.next_in = wait; return round; }
        for (const auto &item : next.second) {
            round.items.emplace(item.url(), item);
            handler.startedFetch(item);
        }
    }
    return round;
}

static bool has(const Round &round, const std::string &url) { return round.items.find(url) != round.items.end(); }

static std::unique_ptr<HTMLManifestHandler> make_handler(ObjectController &controller, const std::string &text, const std::string &url)
{
    if (g_old_behaviour) return nullptr;
    std::unique_ptr<HTMLManifestHandler> handler(new HTMLManifestHandler(object_of(text, url), &controller, true));
    handler->distributionOffset(1500ms);
    return handler;
}

static void the_handler_for_each_media_type()
{
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    for (const char *media_type : {"text/html", "TEXT/HTML", "text/html;charset=UTF-8", "application/xhtml+xml"}) {
        std::unique_ptr<ManifestHandler> handler;
        if (!g_old_behaviour) handler.reset(ManifestHandlerFactory::makeManifestHandler(object_of(PAGE, PAGE_URL, media_type), &controller, true, SUITABLE_FOR_STREAMING));
        check(handler && handler->manifestHandlerType() == HTMLManifestHandler::manifestHandlerTypeName(),
              std::string("a page of the media type ") + media_type + " gets the HTML handler for a segment stream");
    }
    std::unique_ptr<ManifestHandler> carousel(ManifestHandlerFactory::makeManifestHandler(object_of(PAGE, PAGE_URL), &controller, true, SUITABLE_FOR_CAROUSEL));
    check(!carousel, "but a carousel or a collection does not get one");
}

static void the_resources_of_the_page_are_ingested_and_repeated()
{
    HTMLManifestHandler::resourceRepetitionRate(5000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    auto handler = make_handler(controller, PAGE, PAGE_URL);
    if (!handler) { check(false, "the HTML handler is made for a page"); return; }

    Round first = take_due(*handler);
    check(first.items.size() == 4, "the four resources of the page are due at once (got " + std::to_string(first.items.size()) + ")");
    check(has(first, ORIGIN + "css/site.css") && has(first, ORIGIN + "js/app.js") && has(first, "http://origin.example/img/logo.png") && has(first, ORIGIN + "frames/side.html"),
          "at their URLs, resolved against that of the page");
    check(!has(first, ORIGIN + "more.html"), "the link to another page is not a resource");
    bool all_kept = !first.items.empty(), all_offset = !first.items.empty(), none_clean_up = true, bases = !first.items.empty();
    for (const auto &[url, item] : first.items) {
        all_kept = all_kept && item.markAsKeepAfterSend();
        all_offset = all_offset && item.distributionOffset() && *item.distributionOffset() == 1500ms;
        none_clean_up = none_clean_up && !item.cleanUpTime();
        bases = bases && item.objIngestBaseUrl() && *item.objIngestBaseUrl() == ORIGIN;
    }
    check(all_kept, "the resources are kept after they are sent, as they are sent again");
    check(all_offset, "they are dated from their first byte with the distribution offset");
    check(none_clean_up, "and have no end of availability, as they are sent again and again");
    check(bases, "and carry the object ingest base URL of the Distribution Session, for the rewriting of their URLs");
    check(first.next_in && *first.next_in > 3.5 && *first.next_in < 6.0, "the page and the resources come round again after the repetition rate of five seconds");

    auto next = handler->nextIngestItems();
    std::set<std::string> repeated;
    for (const auto &item : next.second) repeated.insert(item.url());
    check(repeated.contains(PAGE_URL), "the entry point itself is among the objects that are sent again");
}

static void what_a_resource_refers_to_is_ingested_too()
{
    HTMLManifestHandler::resourceRepetitionRate(30000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    auto handler = make_handler(controller, PAGE, PAGE_URL);
    if (!handler) { check(false, "the HTML handler is made for a page"); return; }
    take_due(*handler);

    handler->objectIngested(object_of("@import 'base.css'; .logo { background: url(../img/bg.png) } @font-face { src: url(fonts/f.woff2) }", ORIGIN + "css/site.css", "text/css"));
    Round round = take_due(*handler);
    check(round.items.size() == 3 && has(round, ORIGIN + "css/base.css") && has(round, ORIGIN + "img/bg.png") && has(round, ORIGIN + "css/fonts/f.woff2"),
          "the resources that a style sheet refers to are ingested, resolved against the URL of the style sheet (got " + std::to_string(round.items.size()) + ")");

    handler->objectIngested(object_of("body { background: url(deep.png) }", ORIGIN + "css/base.css", "text/css"));
    round = take_due(*handler);
    check(round.items.size() == 1 && has(round, ORIGIN + "css/deep.png"), "and those that one of them refers to, in their turn");

    handler->objectIngested(object_of("<img src=\"side.png\"><link rel=\"stylesheet\" href=\"side.css\">", ORIGIN + "frames/side.html"));
    round = take_due(*handler);
    check(round.items.size() == 2 && has(round, ORIGIN + "frames/side.png") && has(round, ORIGIN + "frames/side.css"), "the resources of a page of a frame are ingested as well");

    handler->objectIngested(object_of("p { background: url(stray.png) }", ORIGIN + "css/not-referred-to.css", "text/css"));
    handler->objectIngested(object_of("some data", ORIGIN + "js/app.js", "text/javascript"));
    round = take_due(*handler);
    check(round.items.empty(), "an object that the page does not refer to is not read, nor is one that is not a page or a style sheet");

    /* The same resources are given again: nothing new. */
    handler->objectIngested(object_of("body { background: url(deep.png) }", ORIGIN + "css/base.css", "text/css"));
    round = take_due(*handler);
    check(round.items.empty(), "a style sheet that is ingested again gives nothing new");
}

static void a_new_version_of_the_page_drops_what_it_no_longer_refers_to()
{
    HTMLManifestHandler::resourceRepetitionRate(30000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    auto handler = make_handler(controller, PAGE, PAGE_URL);
    if (!handler) { check(false, "the HTML handler is made for a page"); return; }
    take_due(*handler);
    handler->objectIngested(object_of("p { background: url(img/bg.png) }", ORIGIN + "css/site.css", "text/css"));
    check(has(take_due(*handler), ORIGIN + "css/img/bg.png"), "what the style sheet refers to is ingested before the new version of the page");

    const bool updated = handler->update(object_of("<html><body><img src=\"/img/logo.png\"><img src=\"new.png\"></body></html>", PAGE_URL));
    check(updated, "a new version of the page is taken");
    Round round = take_due(*handler);
    check(has(round, ORIGIN + "new.png") && !has(round, "http://origin.example/img/logo.png"), "the resource that it adds is ingested, and the one that it had before is not ingested again before its turn");

    /* what comes round again is what the page refers to now */
    auto next = handler->nextIngestItems();
    std::set<std::string> repeated;
    for (const auto &item : next.second) repeated.insert(item.url());
    check(!repeated.contains(ORIGIN + "css/site.css") && !repeated.contains(ORIGIN + "css/img/bg.png") && !repeated.contains(ORIGIN + "js/app.js"),
          "the style sheet, what it referred to and the script that the new version has no more are not sent again");
}

static void without_a_repetition_rate_nothing_comes_round_again()
{
    HTMLManifestHandler::resourceRepetitionRate(0ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    auto handler = make_handler(controller, PAGE, PAGE_URL);
    if (!handler) { check(false, "the HTML handler is made for a page"); return; }
    Round round = take_due(*handler);
    check(round.items.size() == 4 && !round.next_in, "a repetition rate of zero leaves the resources of the page each ingested once (got " + std::to_string(round.items.size()) + " objects)");
}

/* ---- the controller ---- */

class TestStreamingController : public ObjectStreamingController {
public:
    TestStreamingController(DistributionSession &session) : ObjectStreamingController(session) {};
    virtual ~TestStreamingController() {};

    void configure(ManifestHandler &handler) { configureManifestHandler(handler); };
    bool includes() { return includeManifest(); };
    bool active(const std::shared_ptr<ObjectStore::Object> &object) { return checkObjectActiveInManifest(object); };
    void ingested(const std::shared_ptr<ObjectStore::Object> &object) { finishRequestInManifestHandler(object); };
    void use(std::shared_ptr<ManifestHandler> &&handler) { manifestHandler(std::move(handler)); };

protected:
    virtual std::pair<std::optional<std::chrono::milliseconds>, std::optional<std::chrono::milliseconds> > streamingTimes() const override
    {
        return std::make_pair(std::optional<std::chrono::milliseconds>(700ms), std::optional<std::chrono::milliseconds>(45000ms));
    };
};

static void the_streaming_controller_serves_an_html_page()
{
    HTMLManifestHandler::resourceRepetitionRate(30000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    TestStreamingController controller(session);
    if (g_old_behaviour) { check(false, "the streaming controller serves an HTML page"); return; }

    IdleController store_owner(session);
    std::shared_ptr<HTMLManifestHandler> handler(new HTMLManifestHandler(object_of(PAGE, PAGE_URL), &store_owner, true));
    controller.configure(*handler);
    controller.use(handler);

    check(controller.includes(), "the controller puts the entry point in the stream, which is where a client that joins finds it");
    Round round = take_due(*handler);
    bool times = !round.items.empty();
    for (const auto &[url, item] : round.items) times = times && item.distributionOffset() && *item.distributionOffset() == 700ms;
    check(times, "the distribution offset of the configuration reaches the handler before it is used");

    auto sheet = object_of("p { background: url(img/bg.png) }", ORIGIN + "css/site.css", "text/css");
    check(controller.active(sheet), "an object that the HTML handler fetched is active");
    controller.ingested(sheet);
    round = take_due(*handler);
    check(has(round, ORIGIN + "css/img/bg.png"), "and a style sheet that has been ingested is read by the handler, which then asks for what it refers to");
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;
    }
    ogs_core_initialize();
    initialise_logging();
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    HTMLManifestHandler::resourceRepetitionRate(5000ms); // so that no application is needed for the configuration
    the_reader_of_a_page();
    the_reader_of_a_style_sheet();
    the_handler_for_each_media_type();
    the_resources_of_the_page_are_ingested_and_repeated();
    what_a_resource_refers_to_is_ingested_too();
    a_new_version_of_the_page_drops_what_it_no_longer_refers_to();
    without_a_repetition_rate_nothing_comes_round_again();
    the_streaming_controller_serves_an_html_page();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
