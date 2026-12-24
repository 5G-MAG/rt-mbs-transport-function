#ifndef _MBS_TF_CONTEXT_HH_
#define _MBS_TF_CONTEXT_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: MBSTF Context
 ******************************************************************************
 * Copyright: (C)2024-2026 British Broadcasting Corporation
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

#include <chrono>
#include <map>
#include <sys/socket.h>
#include <memory>
#include <optional>
#include <vector>

#include "MbsAsServer.hh"
#include "QueryParameterRules.hh"
#include "UpdateResponseRules.hh"
#include "RepairRegistry.hh"

#include "ogs-sbi.h"
#include "ogs-app.h"

#include "common.hh"

MBSTF_NAMESPACE_START

class DistributionSession;
class Open5GSSBIServer;
class Open5GSSockAddr;
class Open5GSYamlIter;

struct ContextTestAccess;

class Context {
    friend struct ContextTestAccess; /* lets tests/test_PushIngestConfig.cc read one configuration entry, in place of a whole configuration */
public:
    Context();
    Context(Context &&other) = delete;
    Context(const Context &other) = delete;
    Context &operator=(Context &&other) = delete;
    Context &operator=(const Context &other) = delete;
    virtual ~Context();

    bool checkSbiConfig(); // false for an mbstf.sbi that is not in the sections server and client
    bool parseConfig();

    std::vector<std::shared_ptr<Open5GSSockAddr> > DistributionSessionServerAddress();

/*
    void addDistributionSession(const std::string &session_id, const std::shared_ptr<DistributionSession> &session) {
        distributionSessions.insert(std::make_pair(session_id, std::shared_ptr<DistributionSession>(session)));
    }
*/
    void addDistributionSession(const std::shared_ptr<DistributionSession> &DistributionSession);
    void deleteDistributionSession(const std::string &distributionSessionid);

    /** Stop every ingest worker in every Distribution Session, destroying nothing.
     *
     * Establishes, before teardown starts, that no ingest worker is running. Leaving them to
     * stop as their owners are destroyed is too late: they keep fetching and writing into
     * objects the teardown is already dismantling.
     */
    void abortAllIngest();
    /* The same, for each session's output threads. */
    void abortAllOutput();
    const std::shared_ptr<DistributionSession> &findDistributionSession(const std::string &distributionSessionid);

    /* The co-located MBS AS (TS 26.502 V19.5.0 clause 4.3.4). Declared before the Distribution Sessions so that they are destroyed first and the
       registry they feed outlives them. */
    struct {
        std::optional<struct sockaddr_storage> address; /* mbstf.mbsAs, the first one configured: where the MBS AS listens */
        std::optional<MbsAsServer::TlsFiles> tls;       /* its tls: block, when it has one: the MBS AS then serves HTTPS only */
    } mbsAs;
    /* mbstf.mbsAsIngest: whether the MBS AS takes the objects that an MBSTF publishes to it, and from which clients; off unless it is given */
    MbsAsIngest::Settings mbsAsIngest;
    /* mbstf.mbsAsPull: where the MBS AS fetches the objects that it does not hold from, when it ingests by pull; off unless it is given */
    MbsAsPull::Settings mbsAsPull;
    /* mbstf.packetFec: what a Packet Distribution Session that has fecInformation takes from the operator for the MBMS FEC scheme (TS 26.346 clause 8.2.2):
       the symbol size T and the maximum source block length MSBL of the FEC Object Transmission Information, which the Session Description of the
       service has to give to the receivers, how long a source block may stay open, and the destination UDP port of the FEC repair packets. */
    struct PacketFecOptions {
        uint16_t symbolSize = 512;
        uint16_t maxSourceBlockLength = 1000;
        unsigned sourceBlockMilliseconds = 1000;
        std::optional<uint16_t> repairPort;         /* unset: the port next to the destination port of the flow */
    } packetFec;
    /* How long an object is kept for repair after it was stored, and the most octets kept for one Distribution Session. Both are set by
       mbstf.repairRetentionSeconds and mbstf.repairMaxOctetsPerSession. The defaults are the operator's to change: the retention has to outlast the
       back-off time of the clients (the MBSF announces it) plus the repair itself, and the octet limit is what a session may use. */
    std::chrono::seconds repairRetention{3600};
    std::size_t repairMaxOctetsPerSession{536870912}; /* 512 MiB */
    std::shared_ptr<RepairRegistry> repairRegistry;   /* null unless the MBS AS is configured and running */
    /** Start the MBS AS if mbstf.mbsAs is configured. A failure to listen is reported and leaves the MBS AS off; nothing else depends on it. */
    void startMbsAs();
    /** Check the files of every tls block that a server of the MBSTF is going to use (mbstf.mbsAs, mbstf.httpPushIngest), throwing std::runtime_error
     * for the first that cannot be used. The MBSTF is then refused at start, whatever the server it was for: the object push server would otherwise be
     * found to be unusable by the first Ingest Session that asks for it. A password for a key that is not encrypted is warned about and not refused. */
    void checkTlsSettings() const;

    enum ServerType {
        SERVER_DISTRIBUTION_SESSION,
        SERVER_OBJECT_PUSH,
        SERVER_RTP,
        SERVER_MAX_NUM
    };

    std::map<std::string, std::shared_ptr<DistributionSession> > distributionSessions;
    std::vector<std::shared_ptr<Open5GSSBIServer> > servers[SERVER_MAX_NUM];

    /* The address and port of mbstf.httpPushIngest, as configured. libmicrohttpd opens the socket
       itself, in PushObjectIngester, so no SBI server is made for it and the address is only kept. */
    struct {
        bool entryRead = false;                         /* an entry has been read: the first one is the one that is used */
        std::optional<struct sockaddr_storage> address; /* the first one configured */
        std::optional<std::string> advertise;           /* the host to put in the ingest URL, if one is given */
        std::optional<TlsFiles> tls;                    /* its tls: block, when it has one: the object push server then serves HTTPS only */
    } pushIngest;
    struct {
        std::optional<struct sockaddr_storage> address; /* the first one configured */
        std::optional<std::string> advertise;           /* the address to give the Application Provider, if one is given */
    } packetIngest; /**< mbstf.packetIngest: with a fixed port, one socket serves every unicast packet ingest session */
    /** The success response to the PATCH of a Distribution Session (mbstf.updateResponse): 200 with the representation, the default, or 204 with no content.
     *  Basis: 3GPP TS 29.581 V19.3.0, clause 5.2.2.3.1. */
    updateresponse::Style updateResponseStyle = updateresponse::Style::REPRESENTATION;

    /** Whether a request with a query parameter is rejected when its method is safe (mbstf.unsupportedQueryParameters, ignore by default); the API has no query parameter, and a
     *  request with a method that is not safe is rejected whatever this says.
     *  Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.9. */
    bool rejectUnsupportedQueryParameters = false;
    struct {
        unsigned int distMaxAge;
        unsigned int defaultObjectMaxAge; // Use if not given by push/pull resource Cache-Control.
    } cacheControl;
    int totalMaxBitRateSoftLimit; //< total maximum bit rate this MBSTF ought to asked to handle
    /**< MTU, in bytes, of the path a distribution session's packets travel to the receiver.
     *
     * FLUTE encoding symbols are sized from this, so a value larger than the path can carry puts
     * every multi-symbol object into datagrams that do not arrive. RFC 5651 section 6.1: "However,
     * network efficiency considerations recommend that the sender uses an as large as possible
     * packet payload size, but in such a way that packets do not exceed the network's maximum
     * transmission unit size (MTU), or when fragmentation coupled with packet loss might introduce
     * severe inefficiency in the transmission."
     *
     * getsockopt(IP_MTU) on a socket to the session's tunnel address, or to its SSM destination
     * when there is no tunnel, measures the first hop only. Where the MBSTF and the ingress point
     * are co-located, which is every single-host deployment, that hop is the loopback interface
     * and the answer is the loopback MTU, 65536 on Linux; and where a tunnel is configured the
     * datagram is re-encapsulated and forwarded over a path the MBSTF cannot measure at all. The
     * measurement is therefore a ceiling on the first hop, never a description of the whole path.
     *
     * Optional. When unset, the measured MTU of a route that leaves the host is used, so jumbo
     * frames configured on the interfaces are used too. When set, it caps the measured value, for a
     * deployment whose downlink carries less than the outgoing interface. Where nothing can be
     * measured (loopback, or no socket), this value is used, or kDefaultPathMtu when unset.
     */
    std::optional<int> pathMtu;

    /**< The path MTU assumed where none can be measured and the operator states none, in bytes.
     *
     * The conventional Ethernet MTU. No clause fixes it: it is a documented default, and a
     * deployment whose path differs sets mbstf.pathMtu. Sizing symbols below the path MTU costs
     * efficiency; sizing them above it costs delivery, so the default is the safe side of that.
     */
    static constexpr int kDefaultPathMtu = 1500;

    int consecutiveIngestFailuresBeforeDeactivate; //< The number of consecutive ingest failures allowed before the session aborts
    /** How many times a StatusNotify answered 5xx may be re-offered before its events are dropped.
     *
     * RFC 9110 section 15 makes a 5xx a server-side failure of an apparently valid request, so the
     * same notification may succeed later; a 4xx is never re-offered. No clause bounds the number of
     * attempts, so this is an explicit default the operator can override (RULES.md rule 12), set to
     * the same budget as consecutiveIngestFailuresBeforeDeactivate above for consistency within this
     * component rather than from any measurement. Zero disables re-offering.
     */
    int notifyRetryAttempts;
    /** How long to wait, in seconds, before re-offering a StatusNotify that was answered 5xx.
     *
     * A 5xx may clear, so the wait is what stops an overloaded consumer being hit again immediately.
     * No clause gives a figure, so this is an explicit default the operator can override (rule 12).
     * Five seconds is short enough that a retried notification is still timely and long enough that
     * a consumer restarting is not struck mid-restart; raise it where a consumer is known to recover
     * more slowly. Zero re-offers on the next notification instead of on a timer.
     */
    int notifyRetryDelay;
    size_t packetModeSchedulingQueueSize; //< The maximum queue size for packet mode scheduling per DistSession
    /** How many PullObjectIngester instances one Distribution Session may run at once.
     *
     * The scheduled pull used to keep one ingester per item in the content provider's manifest, so
     * the thread count was whatever that manifest happened to contain: a 157 object carousel ran
     * 157 ingesters, and each carries an ingest worker and an asynchronous event thread. Nothing
     * an operator sets bounded it.
     *
     * No clause governs this, so it is an explicit default the operator can override (RULES.md
     * rule 12). What the ceiling is for is stopping a manifest from dictating the thread count
     * without limit, not tuning parallelism, so the default is set high enough that manifests of
     * realistic size keep the behaviour they had, one ingester per item, and only a manifest far
     * larger than any this has been run against is capped. Lower it where a deployment needs a
     * tighter thread budget and can accept fetches being serialised.
     *
     * Items are queued per ingester and sorted by deadline, so a ceiling below the item count
     * serialises fetches within an ingester rather than dropping any item. Measured on a 157
     * object carousel: at a ceiling of 32 the process ran 73 threads against 323 uncapped, and
     * distinct objects completed more slowly, which is why the default is not that low.
     */
    size_t maxConcurrentPullIngesters;
    static constexpr size_t kDefaultMaxConcurrentPullIngesters = 256;
    /** The earliest File@Expires, counted from the moment an object is sent, that the FDT will carry.
     *
     * An object arriving from the origin with Cache-Control and Age already past expiry would otherwise be
     * announced as expired in the FDT, and the MBS Client would not cache it. Carousel objects are given at
     * least twice their repetition interval instead; this applies to objects sent once, and is the floor for
     * carousel objects. No clause names a value: it is an operator setting (mbstf.minimumObjectExpiry).
     */
    std::chrono::milliseconds minimumObjectExpiry;
    /** Whether an Object Distribution Session that pulls its objects is reported ESTABLISHED only once its first object has been ingested.
     *
     * TS 26.502 V19.6.0 clause 5.3 (step 13, NOTE 2) leaves it to the provisioned method and its configuration whether success of the establishment
     * is a network association with the MBS Application Provider or the ingest of an initial object. Nothing in the Nmbstf API
     * provisions the choice, so it is the operator's (mbstf.objectSessionRequiresInitialObject), and false by default: the session is ESTABLISHED
     * as the ingest is started, as it always was.
     */
    bool objectSessionRequiresInitialObject;
    /** Whether a Packet Distribution Session is reported ESTABLISHED only once the first packet has been received through its ingest tunnel.
     *
     * TS 26.502 V19.6.0 clause 4.6.1 (NOTE) says that establishing the ingest of the Packet Distribution Method may require a data ingest tunnel to be
     * established and at least one data packet to be received through it. As for objectSessionRequiresInitialObject, the choice is the operator's
     * (mbstf.packetSessionRequiresFirstPacket) and false by default.
     */
    bool packetSessionRequiresFirstPacket;
    static constexpr std::chrono::milliseconds kDefaultMinimumObjectExpiry{10000};
    struct {
        /** The maximum time allowed before the manifest will be transmitted again
         *
         * This may be overridden my ManifestHandler specific class configuration.
         */
        std::optional<std::chrono::milliseconds> manifestRepetitionRate = std::nullopt;
        /** The distribution offset of the segment streaming operating mode (mbstf.manifestHandler.distributionOffset): the time after the
         * reception of the first byte of an object at which the object is available to the MBS Client (counted from the time that a DASH MPD gives
         * for the object, if that is later). None is an offset of zero, and for an object of a DASH MPD the time that the MPD gives.
         * Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5. */
        std::optional<std::chrono::milliseconds> distributionOffset = std::nullopt;
        /** The clean-up time of the segment streaming operating mode (mbstf.manifestHandler.cleanUpTime): the time after the reception of the
         * first byte of an object at which the object is no longer available, in place of the time that a DASH MPD gives. None gives the object
         * no availability end time, and for an object of a DASH MPD the time that the MPD gives.
         * Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5. */
        std::optional<std::chrono::milliseconds> cleanUpTime = std::nullopt;
    } manifestGlobals; //< ManifestHandler global configuration (can be overridden by ManifestHandler implement specific config)
    // TS 29.500 V19.7.1 cl.5.2.7.2/table 5.2.7.1-1: 413 (Content Too Large) is mandatory for PATCH and POST. No
    // configuration key sets this limit; unset, the 16 million octets that TS 29.501 V19.5.0 cl.6.2 allows a JSON body apply.
    std::optional<size_t> maxRequestBodySize;

    /** Parse a configuration time duration string
     *
     * Format:
     *     <INTEGER>[<UNITS>]
     *     Where INTEGER is any positive whole number in decimal and UNITS is optional and either "w", "d", "h", "m", "s" or "ms"
     *     for weeks, days, hours, minutes, seconds or milliseconds respectively. UNITS will be assumed to be seconds if not given.
     *
     * @param duration_string The duration in the format described.
     * @return The duration in milliseconds.
     * @throw std::out_of_range If the duration string cannnot be parsed into a duration.
     */
    static std::chrono::milliseconds parseDuration(const std::string &duration_string);

private:
    std::unique_ptr<MbsAsServer> m_mbsAsServer; /* destroyed before the Distribution Sessions, which only stops serving; the registry outlives it */
    void parseCacheControl(Open5GSYamlIter &iter);
    void parseRedirect(Open5GSYamlIter &iter);
    void parseMbsAsIngest(Open5GSYamlIter &iter);
    void parseMbsAsPull(Open5GSYamlIter &iter);
    void parsePacketFec(Open5GSYamlIter &iter);
    void parseObjectProtection(Open5GSYamlIter &iter);
    void parseBroadcastRepair(Open5GSYamlIter &iter);
    void parseManifestHandlerGlobals(const std::string &pc_key, Open5GSYamlIter &iter);
    void parseConfiguration(std::string &pc_key, Open5GSYamlIter &iter);
    int checkForAddr(ogs_socknode_t *node);
    void updateNFLoad();
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_CONTEXT_HH_ */
