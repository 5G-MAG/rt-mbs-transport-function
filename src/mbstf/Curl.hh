#ifndef _MBS_TF_CURL_HH_
#define _MBS_TF_CURL_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: cURL client
 ******************************************************************************
 * Copyright: (C)2025 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 *            David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#pragma once

#include <curl/curl.h>
#include <iostream>
#include <string>
#include <mutex>
#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <optional>
#include <vector>
#include "common.hh"

MBSTF_NAMESPACE_START

class Curl {
public:
    using date_time_type = std::chrono::system_clock::time_point;

    Curl();
    ~Curl();

    long get(const std::string& url, std::chrono::milliseconds timeout, const std::optional<date_time_type> &last_modified = std::nullopt, const std::optional<std::string> &etag = std::nullopt);
    std::vector<unsigned char> &getData();
    const std::vector<unsigned char> &getData() const;
    const std::string &getEtag() const;
    const std::string &getContentType() const;
    const date_time_type &getLastModified() const;
    const std::string &getEffectiveUrl() const;
    const std::string &getPermanentRedirectUrl() const;
    unsigned long getCacheControlMaxAge() const;
    unsigned long getAge() const;
    int getResponseCode() const;
    /** When the first byte of the response of the last request was received, if it was. */
    const std::optional<date_time_type> &getFirstByteTime() const { return m_firstByteTime; };

    void abortFetch();

    Curl &setUserAgent(const std::string &user_agent);

    /** The PEM file of the certificates that every HTTPS request of this process is verified against, in place of libcurl's default bundle file
     * (CURLOPT_CAINFO); empty for libcurl's defaults. TS 26.517 V19.3.0 clause 8.2.1.1: "TLS [24] shall be supported on these interfaces": the MBS AF
     * that the MBSTF pulls object manifests and User Service Description bundles from (MBS-11) is served with a certificate of the deployment. */
    static void setCaFile(const std::string &path);
    static std::string caFile();

private:
    long __get(const std::string& url, std::chrono::milliseconds timeout, const std::map<std::string,std::string> &request_headers);
    bool extractProtocolAndStatusCode(std::string_view &status_line);
    void processHeaderLine(std::string_view &header_line);
    static size_t headerCallback(char* buffer, size_t size, size_t numberOfItems, void* userData);
    static size_t writeCallback(void* contents, size_t memberSize, size_t numberOfMembers, void* userData);
    static int progressCallback(void *userData, curl_off_t downloadTotal, curl_off_t downloaded, curl_off_t uploadTotal, curl_off_t uploaded);

    CURL* m_curl;
    std::atomic_bool m_aborted{false};
    int m_hdrState;
    std::vector<unsigned char> m_receivedData;
    std::string m_etag;
    std::string m_contentType;
    date_time_type m_lastModified;
    std::string m_effectiveUrl;
    std::optional<date_time_type> m_firstByteTime;
    std::string m_userAgent;
    std::string m_protocol;
    int m_statusCode;
    std::string m_permanentRedirectUrl;
    unsigned long m_cacheControlMaxAge;
    unsigned long m_age;
    char m_errorBuffer[CURL_ERROR_SIZE]; // the detail that libcurl writes for a failed request, given to it again at each request
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_CURL_HH_ */

