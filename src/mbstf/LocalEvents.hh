#ifndef _MBS_TF_LOCAL_EVENTS_HH_
#define _MBS_TF_LOCAL_EVENTS_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Local Events
 ******************************************************************************
 * Copyright: (C)2025 British Broadcasting Corporation
 * Author(s): David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * Licensed under the License terms and conditions for use, reproduction, and
 * distribution of 5G-MAG software (the “License”).  You may not use this file
 * except in compliance with the License.  You may obtain a copy of the License at
 * https://www.5g-mag.com/reference-tools.  Unless required by applicable law or
 * agreed to in writing, software distributed under the License is distributed on
 * an “AS IS” BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied.
 *
 * See the License for the specific language governing permissions and limitations
 * under the License.
 */
#include "ogs-proto.h"

#include "common.hh"
#include "Open5GSEvent.hh"

MBSTF_NAMESPACE_START

class LocalEvents {
public:
    typedef enum {
        SEND_NOTIFICATION = OGS_MAX_NUM_OF_PROTO_EVENT+1000,
        RELEASE_SUBSCRIPTION_SVC,
        SUBSCRIPTION_EXPIRED,
        NOTIFICATION_RETRY,
        DEACTIVATE_SESSION,
        INITIAL_DATA_INGESTED,
        MTK_DELIVERY
    } LocalEventIds;

    static const char *getEventName(Open5GSEvent &event) {
        if (event.id() < OGS_MAX_NUM_OF_PROTO_EVENT) return ogs_event_get_name(event.ogsEvent());
        if (event.id() == SEND_NOTIFICATION) return "SEND_NOTIFICATION";
        if (event.id() == RELEASE_SUBSCRIPTION_SVC) return "RELEASE_SUBSCRIPTION_SVC";
        if (event.id() == SUBSCRIPTION_EXPIRED) return "SUBSCRIPTION_EXPIRED";
        if (event.id() == NOTIFICATION_RETRY) return "NOTIFICATION_RETRY";
        if (event.id() == DEACTIVATE_SESSION) return "DEACTIVATE_SESSION";
        if (event.id() == INITIAL_DATA_INGESTED) return "INITIAL_DATA_INGESTED";
        if (event.id() == MTK_DELIVERY) return "MTK_DELIVERY";
        return "Unknown event";
    };
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_LOCAL_EVENTS_HH_ */
