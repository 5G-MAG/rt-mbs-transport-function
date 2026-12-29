/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: what the FDT Instance of the object list says about each object, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Rows of the cards of the 5G-MAG project boards for the object list that the MBSTF describes in the FDT Instance of the FLUTE session (cards 279 and 280):
 * 7ec9f51edf31 (ingested objects are delivered with FLUTE), d990d20fa5a0 (the profiled FDT schema), ab9f5162ac11, 30b7943e695d, edb42a11a4f0 and 408599275ae9 (the URL of each object, derived from its ingest URL and
 * rewritten with the Object distribution base URL) and 68b737fcf425 (the entity tag of the object as the File-ETag). The packagers are run on the real FLUTE
 * Transmitter of rt-libflute, sending to a multicast address of the local host, and the FDT Instance that the Transmitter would send is read as it is made, while
 * the objects are queued and sent (the object list queues one at a time, so the instances read are put together).
 *
 * The object list is described in the FDT Instance under the Profiled FDT Schema (row d990d20fa5a0), whose target namespace is urn:3GPP:metadata:2022:FLUTE:FDT.
 *
 * TS 26.517 V19.3.0 clause 6.2.1: "The @File-ETag represents the value of the HTTP entity tag as defined in clause 8.8.3 of RFC 9110 [19] which may also serve as the version identifier of the File object described by the FDT Instance."
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: "- The URL used by the MBS-Aware Application to request the object, derived from the object ingest URL."
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: "The URL may be rewritten by the MBSTF using the Object distribution base URL property of the MBS Distribution Session."
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: "- The Content-Location element in the FDT Instance shall match the URL of the corresponding object in the object list. When the Application Service Entry Point document is a DASH MPD, this shall also match the URL of a DASH Representation described by that document after any template identifiers have been substituted."
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: "- If an update to the Application Service Entry Point document is delivered as a FLUTE transmission object then the Content-Location element in the FLUTE File Delivery Table for the delivered object shall match the URL of the referenced Application Service Entry Point document."
 */

#include <chrono>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <thread>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "DistributionSession.hh"
#include "ObjectCarouselPackager.hh"
#include "ObjectController.hh"
#include "ObjectListPackager.hh"
#include "ObjectStore.hh"
#include "SsmPort.hh"
#include "openapi/model/CreateReqData.h"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using fiveg_mag_reftools::CJson;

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

/* An ObjectController that does nothing: the packagers ask their controller only for the session's transport session identifier. */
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

static CJson request()
{
    return CJson::parse(R"({"distSession": {"distSessionId": "cab87e4b-01b1-4138-9018-7d30bcb1606b", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "CAROUSEL", "objAcquisitionMethod": "PULL",
                                "objAcquisitionIdsPull": ["manifest.json"]}}})");
}

/* The packagers take their minimum object expiry from the application's configuration, which a unit test does not have. */
class TestCarouselPackager : public ObjectCarouselPackager {
public:
    using ObjectCarouselPackager::ObjectCarouselPackager;
protected:
    virtual std::chrono::milliseconds minimumObjectExpiry() const override { return 30s; }
};

class TestListPackager : public ObjectListPackager {
public:
    using ObjectListPackager::ObjectListPackager;
protected:
    virtual std::optional<std::chrono::milliseconds> minimumObjectExpiry() const override { return 30s; }
};

static std::shared_ptr<ObjectStore::Object> makeObject(const std::string &object_id)
{
    ObjectStore::ObjectData data(3000, 0x31);
    ObjectStore::Metadata metadata(object_id, "application/octet-stream", "http://origin.example/" + object_id,
                                   "http://origin.example/" + object_id, "acquisition-" + object_id,
                                   std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}


/* Slow enough for each object of 3000 octets to take about half a second to send. */
static const uint32_t RATE_KBPS = 40;

static const std::string INGEST_BASE = "http://origin.example/live/";
static const std::string DISTRIBUTION_BASE = "http://mbs.example/app/";

static std::shared_ptr<ObjectStore::Object> makeObject(const std::string &object_id, const std::string &url, bool with_bases, const std::optional<std::string> &etag = std::nullopt)
{
    ObjectStore::ObjectData data(3000, 0x31);
    ObjectStore::Metadata metadata(object_id, "application/octet-stream", url, url, "acquisition-" + object_id, std::chrono::system_clock::now(),
                                   with_bases ? std::optional<std::string>(INGEST_BASE) : std::nullopt,
                                   with_bases ? std::optional<std::string>(DISTRIBUTION_BASE) : std::nullopt);
    if (etag) metadata.entityTag(etag);
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

/* The object list queues one object at a time and the FDT Instance describes the objects that are queued or being sent, so the instances that the packager makes are
   read as they come, until the text asked for is in what has been read or the limit is reached. */
template <class Packager>
static bool collectFdtText(Packager &packager, std::string &seen, const std::vector<std::string> &needles, std::chrono::milliseconds limit)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    std::string last;
    auto all = [&] {
        for (const auto &needle : needles) if (seen.find(needle) == std::string::npos) return false;
        return true;
    };
    while (std::chrono::steady_clock::now() < end && !all()) {
        const std::string now = packager.fdtText();
        if (now != last) {
            seen += now;
            last = now;
        }
        std::this_thread::sleep_for(10ms);
    }
    return all();
}

static bool has(const std::string &text, const std::string &needle) { return text.find(needle) != std::string::npos; }

template <class Packager, class MakeItem>
static void describeTheObjects(const std::string &what, Packager &packager, MakeItem Item)
{
    auto segment = makeObject("segment-1", INGEST_BASE + "video/seg1.m4s", true, std::string("\"etag-of-seg1\""));
    auto entry_point = makeObject("entry-point", INGEST_BASE + "master.m3u8", true);
    auto plain = makeObject("plain", INGEST_BASE + "other/plain.bin", false);
    auto unrelated = makeObject("unrelated", "http://elsewhere.example/x.bin", true);
    packager.add(Item(segment));
    packager.add(Item(entry_point));
    packager.add(Item(plain));
    packager.add(Item(unrelated));

    std::string fdt;
    check(collectFdtText(packager, fdt, {"video/seg1.m4s", "master.m3u8", "other/plain.bin", "elsewhere.example/x.bin"}, 20s), "7ec9f51edf31: " + what + ": the objects ingested are delivered with FLUTE, as the Object Distribution Method does, and are described in the FDT Instance");

    check(packager.fdtIsMbsProfile() && has(fdt, "urn:3GPP:metadata:2022:FLUTE:FDT"), "d990d20fa5a0: " + what + ": the FDT is made under the MBS profile, and its XML is in the namespace of the Profiled FDT Schema");
    check(has(fdt, "Content-Location=\"" + DISTRIBUTION_BASE + "video/seg1.m4s\""),
          "30b7943e695d ab9f5162ac11 408599275ae9: " + what + ": the Content-Location of an object is its ingest URL with the ingest base URL replaced by the Object distribution base URL (" + DISTRIBUTION_BASE + "video/seg1.m4s)");
    check(!has(fdt, INGEST_BASE + "video/seg1.m4s"), "30b7943e695d: " + what + ": the ingest URL of that object is not in the FDT Instance");
    check(has(fdt, "Content-Location=\"" + DISTRIBUTION_BASE + "master.m3u8\""),
          "edb42a11a4f0: " + what + ": the Application Service Entry Point document is delivered under the URL that the MBS-Aware Application requests (" + DISTRIBUTION_BASE + "master.m3u8)");
    check(has(fdt, "Content-Location=\"" + INGEST_BASE + "other/plain.bin\""),
          "ab9f5162ac11: " + what + ": without an Object distribution base URL the Content-Location is the URL that the object was fetched from");
    check(has(fdt, "Content-Location=\"http://elsewhere.example/x.bin\""),
          "30b7943e695d: " + what + ": a URL that does not start with the ingest base URL is not rewritten");
    check(has(fdt, "File-ETag=\"&quot;etag-of-seg1&quot;\"") || has(fdt, "File-ETag=\"\\\"etag-of-seg1\\\"\""),
          "68b737fcf425: " + what + ": the entity tag of the object is the File-ETag of its entry in the FDT Instance (got " + fdt.substr(fdt.find("seg1") == std::string::npos ? 0 : fdt.find("seg1"), 260) + ")");
    packager.flushQueue();
    packager.abortOutput();
}

int main()
{
    ogs_core_initialize();
    initialise_logging();
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    CJson json = request();
    DistributionSession session(json, true);
    auto controller = std::make_shared<IdleController>(session);
    session.setController(controller);
    auto store = std::make_shared<ObjectStore>(*controller);

    {
        SsmPort ssm(5020, "239.255.0.21", std::nullopt);
        TestListPackager packager(store, *controller, ssm, RATE_KBPS, 1400, std::nullopt, 0);
        describeTheObjects("object list", packager, [](const std::shared_ptr<ObjectStore::Object> &o) { return ObjectListPackager::PackageItem(o); });
    }
    {
        SsmPort ssm(5022, "239.255.0.22", std::nullopt);
        TestCarouselPackager packager(store, *controller, ssm, RATE_KBPS, 1400, std::nullopt, 0);
        describeTheObjects("object carousel", packager, [](const std::shared_ptr<ObjectStore::Object> &o) { return ObjectCarouselPackager::PackageItem(o, ObjectCarouselPackager::duration_type(60.0)); });
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
