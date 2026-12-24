#ifndef _MBS_TF_CONTROLLER_HH_
#define _MBS_TF_CONTROLLER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Session Controller Base
 ******************************************************************************
 * Copyright: (C)2024-2025 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include "common.hh"
#include "SubscriptionService.hh"

MBSTF_NAMESPACE_START

class DistributionSession;

class Controller : public SubscriptionService {
public:
    Controller() = delete;
    Controller(DistributionSession &distributionSession);
    Controller(const Controller &) = delete;
    Controller(Controller &&) = delete;

    virtual ~Controller() {};

    Controller &operator=(const Controller &) = delete;
    Controller &operator=(Controller &&) = delete;

    DistributionSession &distributionSession() {return m_distributionSession;};
    const DistributionSession &distributionSession() const {return m_distributionSession;};

    virtual void reconfigure() {};
    /* Applies new output parameters (rate, tunnel, SSM) to the running output only, for a change made
       together with a state change, whose state functions rebuild the inputs themselves. */
    virtual void reconfigureOutput() {};
    /* Checks the session's current parameters with the rules applied when it was created, so an
       update is held to them too. Throws ModelException when they are broken. */
    virtual void validateUpdate() {};

    /** Stop every ingest worker this controller runs, without destroying anything.
     *
     * Called before teardown begins so that no worker is running while the objects it uses are
     * being destroyed. Destruction alone is too late: the workers belong to a base class, so they
     * would stop only after every derived destructor had run, and one of those joins a scheduled
     * pull that can take tens of seconds.
     */
    virtual void abortIngest() { stopAsyncEvents(); };

    /* Stops the output threads (the packager's worker and anything it runs) for shutdown, for the
       reason given for abortIngest(): left to the destructors, they outlive the teardown. */
    virtual void abortOutput() {};

    /* Whether ingest already failed while this controller was being built, before anything could
       subscribe to its events. The Distribution Session asks once its subscriptions exist. */
    virtual bool ingestFailedDuringSetUp() const { return false; };

    /* Whether the Distribution Session is to be reported ESTABLISHED only after the first data (the first object, or the first packet) has been
       ingested. The Distribution Session asks as it enters the ESTABLISHED state, and is told by DistributionSession::initialDataIngested() when
       the data is in. */
    virtual bool requiresInitialData() const { return false; };

    virtual void establishInactiveInputs() = 0; /* Inactive state for DistSession */
    virtual void establishActiveInputs() = 0;   /* Established state for DistSession */
    virtual void activateOutput() = 0;          /* Active state for DistSession */
    virtual void deactivateOutput() = 0;        /* Deactivating state for DistSession */
    virtual void flushPackagerQueue() = 0;      /* Empty packaging queue */

private:
    DistributionSession &m_distributionSession;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_CONTROLLER_HH_ */
