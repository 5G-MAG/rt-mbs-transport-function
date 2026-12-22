/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: FDT Instances that describe every object, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases 6346aba7a2f9 (ProjectTrackers #280, object carousel) and 1fb54b48174e (ProjectTrackers #280, object collection).
 *
 * TS 26.517 V19.3.0 clause 6.2.3.4: “In this operating mode, the FDT Instance should describe all objects that are currently available in the FLUTE Session, considering the potential object update interval.”
 *
 * TS 26.517 V19.3.0 clause 6.2.3.3: “In this operating mode, each FDT Instance delivered in the FLUTE Session should describe all objects that are currently part of the collection.”
 *
 * The packagers are run on the real FLUTE Transmitter of rt-libflute, sending to a multicast address of the local host, and the table of the
 * Transmitter is read once the objects have been sent. With the argument --old-behaviour the packager is told not to keep the objects described,
 * which is how it was before, to show that the test fails then.
 */

#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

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

template <class Packager>
static bool waitForTois(Packager &packager, size_t count, std::chrono::milliseconds limit)
{
    const auto end = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < end) {
        if (packager.fdtDescribedTois().size() == count) return true;
        std::this_thread::sleep_for(50ms);
    }
    return packager.fdtDescribedTois().size() == count;
}

/* Case 6346aba7a2f9: a carousel whose objects wait for their next repetition still describes them. */
static void carouselDescribesWhatIsAvailable(const std::shared_ptr<ObjectStore> &store, ObjectController &controller)
{
    SsmPort ssm(5000, "239.255.0.17", std::nullopt);
    TestCarouselPackager packager(store, controller, ssm, 8000, 1400, std::nullopt, 0);
    if (g_old_behaviour) packager.retainTransmittedInFdt(false);

    auto first = makeObject("carousel-1");
    auto second = makeObject("carousel-2");
    /* repeated once a minute, so that each is sent once and then waits for the next repetition during the test */
    ObjectCarouselPackager::PackageItem first_item(first, ObjectCarouselPackager::duration_type(60.0));
    ObjectCarouselPackager::PackageItem second_item(second, ObjectCarouselPackager::duration_type(60.0));
    packager.add(first_item);
    packager.add(second_item);

    check(waitForTois(packager, 2, 10s), "carousel: both objects are described while they are sent");
    std::this_thread::sleep_for(2s); // both are 3000 octets at 8 Mbit/s: sent long before this
    const auto described = packager.fdtDescribedTois();
    check(described.size() == 2, "carousel: both objects are still described after their transmission, while they wait for their next repetition");

    packager.remove(first_item);
    const auto after_remove = packager.fdtDescribedTois();
    check(after_remove.size() == 1 && after_remove.contains(second_item.toi()) && !after_remove.contains(first_item.toi()),
          "carousel: an object that leaves the carousel is no longer described, and the other still is");

    packager.flushQueue();
    check(packager.fdtDescribedTois().empty(), "carousel: nothing is described once the carousel is emptied");
    packager.abortOutput();
}

/* Case 1fb54b48174e: a collection describes every object of it, however many have been sent. */
static void collectionDescribesTheCollection(const std::shared_ptr<ObjectStore> &store, ObjectController &controller)
{
    SsmPort ssm(5002, "239.255.0.18", std::nullopt);
    TestListPackager packager(store, controller, ssm, 8000, 1400, std::nullopt, 0);
    packager.retainTransmittedInFdt(!g_old_behaviour);

    for (const char *id : {"collection-1", "collection-2", "collection-3"}) {
        packager.add(ObjectListPackager::PackageItem(makeObject(id)));
    }

    check(waitForTois(packager, 3, 10s), "collection: all three objects are described once they have been sent");
    std::this_thread::sleep_for(2s);
    check(packager.fdtDescribedTois().size() == 3, "collection: they are still all described after the last has been sent");

    packager.flushQueue();
    check(packager.fdtDescribedTois().empty(), "collection: nothing is described once the packager is flushed");
    packager.abortOutput();
}

/* An object list that is not a collection (a segment stream) must not keep what it has sent described: the FDT would grow without bound. */
static void streamKeepsNothingAfterSending(const std::shared_ptr<ObjectStore> &store, ObjectController &controller)
{
    SsmPort ssm(5004, "239.255.0.19", std::nullopt);
    TestListPackager packager(store, controller, ssm, 8000, 1400, std::nullopt, 0);
    check(!packager.retainTransmittedInFdt(), "a list packager does not keep the objects described unless told to");
    packager.add(ObjectListPackager::PackageItem(makeObject("segment-1")));
    std::this_thread::sleep_for(3s);
    check(packager.fdtDescribedTois().empty(), "a segment stream describes only what is not yet fully transmitted");
    packager.abortOutput();
}

int main(int argc, char *argv[])
{
    for (int i = 1; i < argc; i++) {
        if (std::strcmp(argv[i], "--old-behaviour") == 0) g_old_behaviour = true;
    }

    ogs_core_initialize();
    initialise_logging();
    /* the packagers write under the domain of the SBI library */
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    CJson json = request();
    DistributionSession session(json, true);
    auto controller = std::make_shared<IdleController>(session);
    session.setController(controller);
    auto store = std::make_shared<ObjectStore>(*controller);

    carouselDescribesWhatIsAvailable(store, *controller);
    collectionDescribesTheCollection(store, *controller);
    if (!g_old_behaviour) streamKeepsNothingAfterSending(store, *controller);

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
