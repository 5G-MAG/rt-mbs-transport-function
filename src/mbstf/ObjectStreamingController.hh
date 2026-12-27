#ifndef _MBS_TF_OBJECT_STREAMING_CONTROLLER_HH_
#define _MBS_TF_OBJECT_STREAMING_CONTROLLER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Object Streaming Controller class
 ******************************************************************************
 * Copyright: (C)2025-2026 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 *            David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <chrono>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <utility>

#include "common.hh"
#include "openapi/model/ObjDistributionData.h"
#include "ObjectManifestController.hh"
#include "ObjectStore.hh"

MBSTF_NAMESPACE_START

class DistributionSession;
class Event;
class ObjectListPackager;
class PullObjectIngester;
class SubscriptionService;
class ObjectManifestController;

class ObjectStreamingController : public ObjectManifestController {
protected:
    virtual unsigned int manifestHandlerSuitability() const override;
public:
    ObjectStreamingController() = delete;
    ObjectStreamingController(DistributionSession&);
    ObjectStreamingController(const ObjectStreamingController&) = delete;
    ObjectStreamingController(ObjectStreamingController&&) = delete;

    virtual ~ObjectStreamingController();

    ObjectStreamingController &operator=(const ObjectStreamingController&) = delete;
    ObjectStreamingController &operator=(ObjectStreamingController&&) = delete;

    std::shared_ptr<ObjectListPackager> getObjectListPackager() const;
    const std::optional<std::string> &getObjectDistributionBaseUrl() const;
    //virtual std::string nextObjectId();

    static unsigned int factoryPriority() { return 50; };

    // Optional: virtual void subscriberRemoved(SubscriptionService &event_service);
    std::string reprString() const {
                std::ostringstream os;
                os << "ObjectStreamingController(controller =" << this << ")";
                return os.str();
    }

    virtual void reconfigureObjectPackager();

protected:
    virtual void setObjectPackager();
    virtual void activateObjectPackager();
    virtual void deactivateObjectPackager();
    /* The presentation manifest (the DASH MPD) is part of the segment stream; an object manifest is only the list of its objects. */
    virtual bool includeManifest() override;
    /* The distribution offset and the clean-up time of the configuration, for the objects of an object manifest. */
    virtual std::pair<std::optional<std::chrono::milliseconds>, std::optional<std::chrono::milliseconds> > streamingTimes() const;
    virtual void configureManifestHandler(ManifestHandler &manifest_handler) override;
    virtual bool checkObjectActiveInManifest(const std::shared_ptr<ObjectStore::Object> &object) override;
    virtual void finishRequestInManifestHandler(const std::shared_ptr<ObjectStore::Object> &object) override;
    virtual void sendToPackager(const std::shared_ptr<ObjectStore::Object> &object);
public:
    virtual bool sendInBandObject(const std::shared_ptr<ObjectStore::Object> &object) override;
protected:

private:
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_OBJECT_STREAMING_CONTROLLER_HH_ */
