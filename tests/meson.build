# License: 5G-MAG Public License (v1.0)
# Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
# Copyright: (C) 2024 British Broadcasting Corporation
#
# Licensed under the License terms and conditions for use, reproduction, and
# distribution of 5G-MAG software (the “License”).  You may not use this file
# except in compliance with the License.  You may obtain a copy of the License
# at https://www.5g-mag.com/reference-tools.  Unless required by applicable
# law or agreed to in writing, software distributed under the License is
# distributed on an “AS IS” BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.
#
# See the License for the specific language governing permissions and
# limitations under the License.

libuuid_dep=dependency('uuid', required:true)
test('test_object_store', 
    executable('testObjectStore', 'test_ObjectStore.cc', test_source_object_store, install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
    ,verbose: true, timeout: 600, protocol: 'exitcode')

test('test_subscriber_subscription',
    executable('testSubscriberSubscription', 'test_SubscriberSubscription.cc', test_source_subscriber_subscription, install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
    ,verbose: true, timeout: 600, protocol: 'exitcode')

test('test_pull_object_ingester',
    executable('testPullObjectIngester', 'test_PullObjectIngester.cc', test_source_pull_object_ingester, install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
    ,verbose: true, timeout: 600, protocol: 'exitcode')

test('test_fec_oti_helper',
    executable('testFecOtiHelper', 'test_FecOtiHelper.cc', test_source_fec_oti_helper, install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 600, protocol: 'exitcode')

test('test_object_list_packager',
    executable('testObjectListPackager', 'test_ObjectListPackager.cc', test_source_object_list_packager, install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 600, protocol: 'exitcode')
#test_object_store = executable('testObjectStore', 'test_ObjectStore.cc', test_source_object_store, install:false, include_directories:[libmbstf_libinc, libinc])
#test_object_store = executable('testObjectStore', 'test_ObjectStore.cc', test_source_object_store, install:false, include_directories:[libmbstf_libinc, libinc])
#test('run_test_object_store', executable('testObjectStore'))

# manifestRepetitionRate(): the manifest of a streaming Distribution Session is repeated when nothing is configured, see the test's own file comment.
test('test_manifest_repetition_default',
    executable('testManifestRepetitionDefault', 'test_7dc5f779ed32_manifest_repetition_default.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# DistributionSessionSubscription::newStatusNotifyRequest(): the 3gpp-Sbi-Callback header of a status notification, see the test's own file comment.
test('test_status_notify_callback_header',
    executable('testStatusNotifyCallbackHeader', 'test_b0fd40ee24e8_96c98403eb43_status_notify_callback_header.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# The Nmbstf-distsession API of the real open5gs-mbstfd: the JSON body of a request has at most 16 million octets, see the test's own file comment.
test('test_json_body_limit',
    executable('testJsonBodyLimit', 'test_1279e15560da_json_body_limit.cc', install:false, dependencies : [dependency('libcurl', required: true)]),
    args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

test('test_push_object_ingester',
    executable('testPushObjectIngester', 'test_PushObjectIngester.cc', test_source_push_object_ingester, install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 600, protocol: 'exitcode')

# Context::parseConfiguration() and the mbstf.httpPushIngest entry: its tls block and advertise name belong to it whether or not it has an address, see the test's own file comment.
test('test_push_ingest_config',
    executable('testPushIngestConfig', 'test_PushIngestConfig.cc', test_source_push_object_ingester, install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 600, protocol: 'exitcode')

# PushObjectIngester::ownDaemonAddress(): the daemon of an ingest session binds the address of mbstf.httpPushIngest, see the test's own file comment.
test('test_push_daemon_address',
    executable('testPushDaemonAddress', 'test_PushDaemonAddress.cc', test_source_push_object_ingester, install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 600, protocol: 'exitcode')

test('test_packet_utilities',
    executable('testPacketUtilities', 'test_PacketUtilities.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 600, protocol: 'exitcode')

test('test_packet_ipv6_headers',
    executable('testPacketIpv6Headers', 'test_PacketIpv6Headers.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 600, protocol: 'exitcode')

test('test_entity_tag',
    executable('testEntityTag', 'test_EntityTag.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 600, protocol: 'exitcode')

test('test_queued_object_set',
    executable('testQueuedObjectSet', 'test_QueuedObjectSet.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 600, protocol: 'exitcode')

test('test_packet_mtu',
    executable('testPacketMtu', 'test_PacketMtu.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

test('test_range_request',
    executable('testRangeRequest', 'test_RangeRequest.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

test('test_repair_object_store',
    executable('testRepairObjectStore', 'test_RepairObjectStore.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

test('test_mbs_as_response',
    executable('testMbsAsResponse', 'test_MbsAsResponse.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

curl_dep_for_tests = dependency('libcurl', required: true)
test('test_mbs_as_server',
    executable('testMbsAsServer', ['test_MbsAsServer.cc', mbstf_app_self_standalone], install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, curl_dep_for_tests])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

test('test_tls_daemon',
    executable('testTlsDaemon', 'test_TlsDaemon.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, curl_dep_for_tests])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# open5gs-mbstfd started with TLS settings that cannot be used: it stops at start, see the test's own file comment.
test('test_tls_startup',
    executable('testTlsStartup', 'test_TlsStartup.cc', install:false),
    args : [mbstfd_exe], verbose: true, timeout: 600, protocol: 'exitcode')

test('test_curl_tls',
    executable('testCurlTls', 'test_CurlTls.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, curl_dep_for_tests])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

test('test_server_identification',
    executable('testServerIdentification', 'test_ServerIdentification.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

test('test_repair_retention',
    executable('testRepairRetention', 'test_RepairRetention.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# ObjectManifestHandler::finishRequest(): when an object of an object manifest is fetched again to check it for updates, see the test's own file comment.
test('test_object_manifest_handler',
    executable('testObjectManifestHandler', 'test_ObjectManifestHandler.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, dependency('libcurl', required: true)])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# Curl::getCacheControlMaxAge(): the max-age of the last response only, see the test's own file comment.
test('test_curl_cache_control',
    executable('testCurlCacheControl', 'test_CurlCacheControl.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, dependency('libcurl', required: true)])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# DistributionSession: objDistributionBaseUrl needs objIngestBaseUrl, see the test's own file comment.
test('test_obj_distribution_base_url_needs_ingest_base_url',
    executable('testObjDistributionBaseUrl', 'test_b4cd68b9ffd3_1bec996b7a36_objDistributionBaseUrl_needs_objIngestBaseUrl.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# The object push endpoint of the real open5gs-mbstfd: its answers carry the Server header, see the test's own file comment.
test('test_push_ingest_server_header',
    executable('testPushIngestServerHeader', 'test_ad3e7023db9a_6c8bc5b3aad0_push_ingest_server_header.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, curl_dep_for_tests]),
    args : [mbstfd_exe], verbose: true, timeout: 180, protocol: 'exitcode')

# The object push endpoint of the real open5gs-mbstfd with a tls block: HTTPS, and nothing else, see the test's own file comment.
test('test_push_ingest_endpoint_tls',
    executable('testPushIngestEndpointTls', 'test_4ed483cc0a65_b1d5cc3eaac6_push_ingest_endpoint_tls.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, curl_dep_for_tests]),
    args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# ObjectCarouselPackager and ObjectListPackager (collection): the FDT describes every object of the carousel or collection, see the test's own file comment.
test('test_fdt_retention',
    executable('testFdtRetention', 'test_6346aba7a2f9_1fb54b48174e_fdt_retention.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Packet Distribution Method: the dscpMarking of a Distribution Session marks the IP header of the packet proxy and the packets sent to the tunnel, see the test's own file comment.
test('test_dscp_marking_packet_session',
    executable('testDscpMarkingPacketSession', 'test_9172573cfbe5_dscp_marking_packet_session.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Packet Distribution Method: the FEC stage of the packet pipeline adds the MBMS FEC scheme (TS 26.346 clause 8.2.2) in proxy and forward-only mode, see the test's own file comment.
test('test_packet_fec_stage',
    executable('testPacketFecStage', 'test_cd1e27bf947d_packet_fec_stage.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Packet Distribution Method: a Packet Distribution Session with fecInformation sends FEC source packets and FEC repair packets from the Nmb2 request to the tunnel, see the test's own file comment.
test('test_packet_fec_daemon',
    executable('testPacketFecDaemon', 'test_cd1e27bf947d_packet_fec_daemon.cc', install:false, dependencies : [dependency('libcurl', required: true), dependency('threads'), boost_dep, rt_libflute_dep, libuuid_dep])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# Object Distribution Method: the dscpMarking of a Distribution Session marks the packets that the FLUTE Transmitter of the carousel and list packagers sends, see the test's own file comment.
test('test_dscp_marking_object_session',
    executable('testDscpMarkingObjectSession', 'test_9172573cfbe5_dscp_marking_object_session.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 180, protocol: 'exitcode')

# Segment streaming operating mode: the availability start and end time of an object are worked out from the reception of its first byte, see the test's own file comment.
test('test_streaming_availability_times',
    executable('testStreamingAvailabilityTimes', 'test_45b011288537_20cb20d979e8_streaming_availability_times.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep, dependency('libmicrohttpd', required: true), dependency('libcurl', required: true)])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Segment streaming operating mode: an explicit object manifest as the object list, see the test's own file comment.
test('test_streaming_object_manifest',
    executable('testStreamingObjectManifest', 'test_f2807d7aa7d1_streaming_object_manifest.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep, dependency('libmicrohttpd', required: true), dependency('libcurl', required: true)])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Segment streaming operating mode: an HLS playlist as the Application Service Entry Point, see the test's own file comment.
test('test_hls_entry_point',
    executable('testHlsEntryPoint', 'test_1dc7d89cc553_d65b7c8a4d9e_hls_entry_point.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Segment streaming operating mode: an HTML page as the Application Service Entry Point, see the test's own file comment.
test('test_html_entry_point',
    executable('testHtmlEntryPoint', 'test_962a71a30879_html_entry_point.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Segment streaming operating mode: an object that cannot reach the client by its availability start time is reported, see the test's own file comment.
test('test_availability_start_delivery',
    executable('testAvailabilityStartDelivery', 'test_37ae5c4c16e8_availability_start_delivery.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# open5gs-mbstfd with the oauth2 section: the Nmbstf-distsession API accepts a request without an access token unless told to require one, then checks the token
# (signature, issuer, expiry, audience, the scope of the API) and answers 401 or 403 as TS 29.500 clause 6.7.3 says, see the test's own file comment.
test('test_access_token_at_nmbstf_distsession',
    executable('testAccessTokenAtNmbstfDistsession', 'test_500cee196976_fddd8d47ca06_access_token_at_nmbstf_distsession.cc', install:false, dependencies : [dependency('openssl'), dependency('libcurl')]),
    args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# Object Distribution Method: the tunnel endpoint of the MB-UPF may have an IPv6 address alone, see the test's own file comment.
test('test_mbupf_tunnel_address_ipv6_object_session',
    executable('testMbUpfTunAddrIpv6ObjectSession', 'test_2f47db13a5f6_mbUpfTunAddr_ipv6_object_session.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Nmbstf-distsession notifications: a subscription that its receiver does not know is ended (TS 29.500 clause 6.2.3), see the test's own file comment.
test('test_notification_receiver_unknown_subscription',
    executable('testNotificationReceiverUnknownSubscription', 'test_b0fd40ee24e8_notification_receiver_unknown_subscription.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# The co-located MBS AS hosts a time service: GET /time answers the current UTC date and time as an xs:dateTime, see the test's own file comment.
test('test_mbs_as_time_service',
    executable('testMbsAsTimeService', ['test_4366faedc989_32446092d092_mbs_as_time_service.cc', mbstf_app_self_standalone], install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, curl_dep_for_tests])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Segment streaming operating mode: the objects of a DASH MPD are dated with the configured distribution offset and clean-up time, see the test's own file comment.
test('test_dash_availability_times',
    executable('testDashAvailabilityTimes', 'test_45b011288537_20cb20d979e8_37ae5c4c16e8_dash_availability_times.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Nmbstf-distsession: a request that fails with an exception no handler caught is answered with 500 and a cause (TS 29.500 clause 5.2.7.2), see the test's own file comment.
test('test_server_failure_causes',
    executable('testServerFailureCauses', 'test_1279e15560da_server_failure_causes.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# Nmbstf-distsession: the limits that turn requests away when the MBSTF would be overloaded, 503 and 429 (TS 29.500 clauses 5.2.7.2 and 6.4.2.1), see the test's own file comment.
test('test_overload_limits',
    executable('testOverloadLimits', 'test_1279e15560da_overload_limits.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, curl_dep_for_tests])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# ObjectManifestHandler::update(): the earliestFetchTime and latestFetchTime of a replacement object manifest hold for the objects it keeps (TS 26.517 clause 6.1.2, TS 26.502 clause 4.5.10), see the test's own file comment.
test('test_fetch_time_replacement',
    executable('testFetchTimeReplacement', 'test_b1f75a5f9f19_9c6729c5d621_a05c96a4c3f5_736f84341bf6_fetch_time_replacement.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, dependency('libcurl', required: true)])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# DistributionSessionSubscription: the expiryTime of a status subscription is read whatever its time zone offset (TS 29.581 clause 6.1.6.2.10), see the test's own file comment.
test('test_subscription_expiry_time_offset',
    executable('testSubscriptionExpiryTimeOffset', 'test_b85ba2867961_subscription_expiry_time_offset.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# DistributionSessionSubscription: the JSON Patch (IETF RFC 6902) of a status subscription has the six operations and applies as a whole (TS 29.581 clause 6.1.3.5.3.2), see the test's own file comment.
test('test_subscription_json_patch',
    executable('testSubscriptionJsonPatch', 'test_36bca0a20456_subscription_json_patch.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# Object Distribution Method, pull: the session is reported ESTABLISHED only once its first object has been ingested, when the operator asks for it (TS 26.502 clause 5.3, step 13 and NOTE 2), see the test's own file comment.
test('test_established_after_initial_object',
    executable('testEstablishedAfterInitialObject', 'test_33cb49a5a6b8_established_after_initial_object.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')
test('test_initial_object_daemon',
    executable('testInitialObjectDaemon', 'test_33cb49a5a6b8_initial_object_daemon.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# PacketIngester on the loopback interface: the unicast tunnel and the source-specific multicast ingest of the Packet Distribution Method (TS 23.247 clause 6.7), see the test's own file comment.
test('test_packet_ingester_loopback',
    executable('testPacketIngesterLoopback', 'test_85d35146f446_packet_ingester_loopback.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# Nmbstf-distsession: a request that the operator has moved to another MBSTF instance is answered 307 or 308 with the Location, the 3gpp-Sbi-Target-Nf-Id header and a RedirectResponse (TS 29.581 clauses 5.2.2 and 6.1.10), see the test's own file comment.
test('test_redirect_response',
    executable('testRedirectResponse', 'test_62a201bbbb9b_7cc5160914c9_cce73607f3c6_2513e3a1c08d_redirect_response.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# Object Distribution Method, repair: the MBSTF publishes the objects it ingests to the ingest endpoint of the MBS AS that objRepairIngestBaseUrl names (push-based ingest at MBS-12, TS 26.502 clause 4.3.4 and TS 29.581 clause 6.1.6.2.5), see the test's own file comment.
test('test_repair_ingest_push',
    executable('testRepairIngestPush', 'test_f03a40022abb_d7e1c207a655_4584f82784f8_cd43d93691fc_repair_ingest_push.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# Object Distribution Method, repair: the MBSTF assigns the endpoint from which an MBS AS that ingests by pull fetches the objects (Object repair exposure base URL, TS 26.502 clauses 4.3.4 and 5.3, TS 29.581 clause 6.1.6.2.5), see the test's own file comment.
test('test_repair_exposure',
    executable('testRepairExposure', 'test_6851aaca7745_c0455609191b_3cfe47e2d50b_66c89fcee768_eed84d37f556_repair_exposure.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# Object repair, push-based ingest: the MBS AS server of the MBSTF takes the objects that an MBSTF publishes to it with PUT or POST (TS 26.502 clause 4.3.4), see the test's own file comment.
test('test_mbs_as_ingest_endpoint',
    executable('testMbsAsIngestEndpoint', 'test_f03a40022abb_mbs_as_ingest_endpoint.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# Object repair, pull-based ingest: the MBS AS server of the MBSTF fetches the objects it does not hold from an endpoint of the MBSTF and caches them (TS 26.502 clause 4.3.4), see the test's own file comment.
test('test_mbs_as_pull',
    executable('testMbsAsPull', 'test_eed84d37f556_mbs_as_pull.cc', install:false, dependencies : [dependency('libcurl', required: true), dependency('threads')])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The MBS AS as an entity of its own (TS 26.502 clauses 4.3.1 and 4.3.4): open5gs-mbsasd takes publications, fetches objects and serves byte ranges without the MBSTF, see the test's own file comment.
test('test_mbsasd_standalone',
    executable('testMbsAsdStandalone', 'test_ac7a8e5b6943_standalone_mbs_as.cc', install:false, dependencies : [dependency('libcurl', required: true), dependency('threads')])
    ,args : [mbsasd_exe, meson.project_build_root() / 'src' / 'mbstf' / 'mbsasd.yaml'], verbose: true, timeout: 300, protocol: 'exitcode')

# Object repair: the MBS AS redirects repair requests to the Session Description of a broadcast/multicast repair session when the operator's thresholds are met (TS 26.346 clauses 9.3.7.1 and 9.3.7.3), see the test's own file comment.
test('test_repair_broadcast_redirect',
    executable('testRepairBroadcastRedirect', 'test_5d9ff15cc40a_255676dc688c_8da9040ce5ba_ad3f7658010b_repair_broadcast_redirect.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# Nmbstf-distsession: the success response to a PATCH is 200 with the representation or 204 with no content, as the operator sets (mbstf.updateResponse), and the Location of a created Distribution Session is the URI of the API, see the test's own file comment.
test('test_distsession_update_response_and_location',
    executable('testDistSessionUpdateResponseAndLocation', 'test_d61d0c96f7e3_fca1d7ab2cd4_distsession_update_response_and_location.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# Segment streaming operating mode: one Application Service Entry Point, taken with its Content-Type from the object that is pushed or pulled, see the test's own file comment.
test('test_entry_point_content_type',
    executable('testEntryPointContentType', 'test_17de911b5185_entry_point_content_type.cc', install:false, dependencies : [dependency('libcurl', required: true), dependency('threads')])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# Nmbstf-distsession: a request whose Content-Length is not the length of its content is answered 411 INCORRECT_LENGTH by the HTTP/2 server of the SBI library (TS 29.500 clauses 5.2.7.1 and 5.2.7.2), see the test's own file comment.
python3_for_tests = find_program('python3', required: true)
test('test_content_length_411',
    python3_for_tests, args : [files('test_1279e15560da_6bbed8ba3a0c_ca87499b09d2_content_length_411.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The Client Credentials Assertion of a request to the Nmbstf-distsession API: the verification and the causes of TS 29.500 clause 6.7.5.2, see the test's own file comment.
test('test_client_credentials_assertion',
    executable('testClientCredentialsAssertion', 'test_1279e15560da_client_credentials_assertion.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, dependency('openssl')])
    ,verbose: true, timeout: 60, protocol: 'exitcode')
test('test_client_credentials_at_nmbstf_distsession',
    executable('testClientCredentialsAtNmbstfDistsession', 'test_1279e15560da_client_credentials_at_nmbstf_distsession.cc', install:false, dependencies : [dependency('openssl'), dependency('libcurl')])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The causes NF_FAILOVER and NF_SERVICE_FAILOVER (mbstf.unavailable), see the test's own file comment.
test('test_unavailable_nf_and_services',
    executable('testUnavailableNfAndServices', 'test_1279e15560da_unavailable_nf_and_services.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
    ,verbose: true, timeout: 60, protocol: 'exitcode')
test('test_unavailable_at_nmbstf_distsession',
    executable('testUnavailableAtNmbstfDistsession', 'test_1279e15560da_unavailable_at_nmbstf_distsession.cc', install:false, dependencies : [dependency('libcurl')])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The limits of the NF as a whole, 429 NF_CONGESTION_RISK and 503 NF_CONGESTION (mbstf.maxNfRequestRate, mbstf.maxResources), see the test's own file comment.
test('test_nf_overload_limits',
    executable('testNfOverloadLimits', 'test_1279e15560da_nf_overload_limits.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, curl_dep_for_tests])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# A metadata unit (an updated Session Description, an updated Associated Delivery Procedure Description) is sent in-band as a file in the FLUTE session (TS 26.346 clause 9.3.7.3), see the test's own file comment.
test('test_in_band_metadata',
    executable('testInBandMetadata', 'test_3194f883acdc_fa8442653463_de8633785b8c_in_band_metadata.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The Retry-After header field of the 429 and 503 answers that turn a request away for an overload (TS 29.500 clauses 6.4.2.2 and 6.4.2.3), see the test's own file comment.
test('test_retry_after',
    executable('testRetryAfter', 'test_1279e15560da_retry_after.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The 400 INVALID_QUERY_PARAM for a query parameter that the API does not have (TS 29.500 clause 5.2.9), see the test's own file comment.
test('test_unsupported_query_parameters',
    executable('testUnsupportedQueryParameters', 'test_1279e15560da_unsupported_query_parameters.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The objects of a Distribution Session are sent as DCFs protected with the MTK of mbstf.objectProtection, and the FDT Instance in a DCF of its own (TS 33.246 clause 6.6.3.2),
# see the tests' own file comments.
test('test_object_protection_rules',
    executable('testObjectProtectionRules', 'test_07e4c5643a83_object_protection_rules.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
    ,verbose: true, timeout: 60, protocol: 'exitcode')
test('test_object_protection',
    executable('testObjectProtection', 'test_07e4c5643a83_object_protection.cc', install:false, dependencies : [dependency('libcurl', required: true), dependency('openssl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# What the MBS AS hosts of an object that is sent protected with the MTK is the DCF that the session carries, see the test's own file comment.
test('test_repair_of_protected_object',
    executable('testRepairOfProtectedObject', 'test_07e4c5643a83_repair_of_protected_object.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, dependency('openssl', required: true)])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# The MBSTF makes the MTK and the MIKEY message that carries it, which the MBSF reads from the in-band carrier (TS 33.501 clause W.4.1.2), and the streaming data of a Packet Distribution
# Session is protected with SRTP and SRTCP under the MTK (TS 33.246 clause 6.6.2), see the tests' own file comments.
test('test_mikey_mtk_message',
    executable('testMikeyMtkMessage', 'test_07e4c5643a83_mikey_mtk_message.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, dependency('openssl', required: true)])
    ,verbose: true, timeout: 60, protocol: 'exitcode')
test('test_srtp',
    executable('testSrtp', 'test_07e4c5643a83_srtp.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, dependency('openssl', required: true)])
    ,verbose: true, timeout: 60, protocol: 'exitcode')
test('test_encapsulated_udp',
    executable('testEncapsulatedUdp', 'test_07e4c5643a83_encapsulated_udp.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
    ,verbose: true, timeout: 60, protocol: 'exitcode')
test('test_srtp_daemon',
    executable('testSrtpDaemon', 'test_07e4c5643a83_srtp_daemon.cc', install:false, dependencies : [dependency('libcurl', required: true), dependency('openssl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')
test('test_mtk_generation',
    executable('testMtkGeneration', 'test_07e4c5643a83_mtk_generation.cc', install:false, dependencies : [dependency('libcurl', required: true), dependency('openssl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')
# The MBSTF multicasts the MIKEY message of the MTK that it made in the FLUTE session, when the session is activated and at the interval of mtkRepeat, and makes a new MTK when the
# mtkLifetime ends (TS 33.501 clause W.4.1.2), see the test's own file comment.
test('test_mtk_multicast_and_renewal',
    executable('testMtkMulticastAndRenewal', 'test_b8dcaf3cae8b_6f87dc23df51_mtk_multicast_and_renewal.cc', install:false, dependencies : [dependency('libcurl', required: true), dependency('openssl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')
# The same for the streaming data of a Packet Distribution Session with SRTP: the MIKEY message goes to UDP port 2269 at the IP destination address of the RTP traffic (TS 33.246 clause 6.3.3.2.2).
test('test_b8dcaf3cae8b_mtk_multicast_packet_session',
    executable('testB8dcaf3cae8bMtkMulticastPacketSession', 'test_b8dcaf3cae8b_mtk_multicast_packet_session.cc', install:false, dependencies : [dependency('libcurl', required: true), dependency('openssl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 600, protocol: 'exitcode')

# A 503 or a 429 of a server that the MBSTF accesses (the origin it pulls from, the consumer it notifies) is not an answer to a request of the API: no INBOUND_SERVER_ERROR (502) arises, see the test's own file comment.
test('test_inbound_server_errors',
    executable('testInboundServerErrors', 'test_1279e15560da_inbound_server_errors.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# A DELETE of a Distribution Session is answered at once while the pull of its objects waits for a slow origin, see the test's own file comment.
test('test_delete_during_pull',
    executable('testDeleteDuringPull', 'test_1279e15560da_delete_during_pull.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# An update that changes an IE which may not be changed (the identifier, the operating mode, the user plane flow information, the repair base URL that the MBSTF assigns, the subscription URI of a Status Subscription) is refused 403 MODIFICATION_NOT_ALLOWED, see the test's own file comment.
test('test_1279e15560da_modification_not_allowed',
    executable('testModificationNotAllowed', 'test_1279e15560da_modification_not_allowed.cc', install:false, dependencies : [dependency('libcurl', required: true)])
    ,args : [mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The Status Subscription resources and the StatusNotify notification of the Nmbstf-distsession API of the real open5gs-mbstfd, validated against the pinned OpenAPI file of TS 29.581, see the test's own file comment.
test('test_status_subscription_api',
    python3_for_tests, args : [files('test_01d10bdcc98b_status_subscription_api.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The supported features that the MBSTF registers for its Nmbstf-distsession service, in the NF profile that it sends to an NRF, see the test's own file comment.
test('test_supported_features_in_the_nf_profile',
    python3_for_tests, args : [files('test_4fd15d4e3a70_supported_features_in_the_nf_profile.py'), mbstfd_exe], verbose: true, timeout: 120, protocol: 'exitcode')

# The Server response header of the API and the User-Agent request header of the pull ingest of the MBSTF, see the test's own file comment.
test('test_server_and_user_agent_identification',
    python3_for_tests, args : [files('test_27d9a494eadf_server_and_user_agent_identification.py'), mbstfd_exe], verbose: true, timeout: 200, protocol: 'exitcode')

# The deletion of an ACTIVE session whose objects were sent must not end the daemon (the thread of the asynchronous events of the controller), see the test's own file comment.
test('test_subscription_service_last_holder_delete_active_session',
    python3_for_tests, args : [files('test_subscription_service_last_holder_delete_active_session.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The operating modes of the Object Distribution Method and the Object acquisition identifiers that each takes, with sessions that pull from an origin of the test, see the test's own file comment.
test('test_object_acquisition_and_operating_modes',
    python3_for_tests, args : [files('test_14cb575e3c90_object_acquisition_and_operating_modes.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# A carousel checks its objects for updates at their origin once the time-to-live that the origin gave has elapsed, see the test's own file comment.
test('test_carousel_update_check',
    python3_for_tests, args : [files('test_2c843954c565_carousel_update_check.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The properties of an object manifest as the MBSTF keeps and schedules them (objects, locator, repetitionInterval, updateInterval, the replacement manifest, the media type), see the test's own file comment.
test('test_object_manifest_properties',
    executable('testObjectManifestProperties', 'test_62221986b639_object_manifest_properties.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, dependency('libcurl', required: true)])
   ,verbose: true, timeout: 60, protocol: 'exitcode')

# The object manifest model is built from the schema file whose file name the specification gives, see the test's own file comment.
test('test_object_manifest_schema_file_name',
    python3_for_tests, args : [files('test_e5cfee85d766_object_manifest_schema_file_name.py')], verbose: true, timeout: 60, protocol: 'exitcode')

# What the FDT Instance of the object list says about each object: the profile, the Content-Location with the Object distribution base URL and the File-ETag, see the test's own file comment.
test('test_object_list_fdt_instance',
    executable('testObjectListFdtInstance', 'test_30b7943e695d_object_list_fdt_instance.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# The transportSessionId of the flow of a Distribution Session is the TSI of its FLUTE session, in the LCT header of the packets that the packager sends, see the test's own file comment.
test('test_transport_session_id_is_the_alc_tsi',
    executable('testTransportSessionIdIsTheAlcTsi', 'test_2fe91c986d35_transport_session_id_is_the_alc_tsi.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep, boost_dep, rt_libflute_dep, libuuid_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# Packet Distribution Method: the Proxy mode sends each ingested UDP payload as one new IP/UDP packet and the Forward-only mode sends the ingested IP packets on unmodified, see the test's own file comment.
test('test_packet_modes',
    executable('testPacketModes', 'test_fd780f7b3732_packet_modes.cc', '../src/mbstf/App.cc', install:false, include_directories:[libmbstf_libinc, libinc], dependencies : [libmbstf_dep])
   ,verbose: true, timeout: 120, protocol: 'exitcode')

# The MBS AS function is co-located with the MBSTF, see the test's own file comment.
test('test_mbs_as_co_located_with_the_mbstf',
    python3_for_tests, args : [files('test_bc69dddb51fc_mbs_as_co_located_with_the_mbstf.py'), mbstfd_exe], verbose: true, timeout: 120, protocol: 'exitcode')

# The resources and operations of the Nmbstf-distsession API of the real open5gs-mbstfd (the collection and the individual resource, the methods, the content types, the status codes, the notification service), validated against the pinned OpenAPI file of TS 29.581, see the test's own file comment.
test('test_distsession_resources_and_operations',
    python3_for_tests, args : [files('test_c8b79e72f662_distsession_resources_and_operations.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The data model of a Distribution Session (the attributes, their presence, the Packet Distribution and Object Distribution Data, the ingest addresses), validated against the pinned OpenAPI file of TS 29.581, see the test's own file comment.
test('test_distsession_data_model',
    python3_for_tests, args : [files('test_e5e263a900c2_distsession_data_model.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The callback URI, the expiry and the event types of the status subscription of a Distribution Session, see the test's own file comment.
test('test_status_subscription_callback_expiry_and_event_types',
    python3_for_tests, args : [files('test_963b61069e86_status_subscription_callback_expiry_and_event_types.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# An Update of a Distribution Session with no PatchItem in an array is refused, see the test's own file comment.
test('test_patch_with_no_patch_item',
    python3_for_tests, args : [files('test_31ca676d1d8f_patch_with_no_patch_item.py'), mbstfd_exe], verbose: true, timeout: 120, protocol: 'exitcode')

# A session in the Packet Proxy mode with multicast ingest and no afSsm is a bad request, see the test's own file comment.
test('test_multicast_ingest_without_afssm',
    python3_for_tests, args : [files('test_71822aa93018_multicast_ingest_without_afssm.py'), mbstfd_exe], verbose: true, timeout: 120, protocol: 'exitcode')

# A pull-based object manifest is acquired again at its updateInterval, see the test's own file comment.
test('test_manifest_polled_at_update_interval',
    python3_for_tests, args : [files('test_17e08b15a0d5_manifest_polled_at_update_interval.py'), mbstfd_exe], verbose: true, timeout: 200, protocol: 'exitcode')

# The ingest provisioning (the manifest of a push session, the object ingest base URL, the packet ingest method) and the failure handling of a session in the ACTIVE state, see the test's own file comment.
test('test_ingest_provisioning_and_failure_handling',
    python3_for_tests, args : [files('test_0da1890f9f69_ingest_provisioning_and_failure_handling.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# The MBS AS serves the objects of a session that is still running, see the test's own file comment.
test('test_mbs_as_serves_the_objects_of_a_running_session',
    python3_for_tests, args : [files('test_d31321703d73_mbs_as_serves_the_objects_of_a_running_session.py'), mbstfd_exe], verbose: true, timeout: 200, protocol: 'exitcode')

# The content of different media types, the quality levels and the cached content of the service requirements of TS 22.261, see the test's own file comment.
test('test_diverse_content_quality_levels_and_cached_content',
    python3_for_tests, args : [files('test_11e068ea95bb_diverse_content_quality_levels_and_cached_content.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')

# A session that is deleted as soon as its object was acquired leaves the daemon running, see the test's own file comment.
test('test_delete_after_the_object_was_acquired_keeps_the_daemon_running',
    python3_for_tests, args : [files('test_a5e43f529972_delete_after_the_object_was_acquired_keeps_the_daemon_running.py'), mbstfd_exe], verbose: true, timeout: 300, protocol: 'exitcode')
