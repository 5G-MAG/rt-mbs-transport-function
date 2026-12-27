/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the Client Credentials Assertion at the Nmbstf-distsession API, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (Distribution Session control in the MBSTF, the errors of TS 29.500 table 5.2.7.2-1 that a producer shall be able to generate), the daemon: starts the
 * real open5gs-mbstfd (its path is the first argument) and sends requests to its Nmbstf-distsession API over HTTP/2 with the headers 3gpp-Sbi-Client-Credentials and
 * 3gpp-Sbi-Source-NF-Client-Credentials. The rules of the verification are tested on their own in test_1279e15560da_client_credentials_assertion.cc; what this test proves is
 * that the daemon applies them to the requests that its server receives, answers with the 403 and the cause of the clause, leaves alone what carries no assertion and what is
 * not an API of a service, and does not start with trust anchors that it cannot read.
 *
 * TS 29.500 V19.7.1 clause 6.7.5.2: “If the verification of the 3gpp-Sbi-Client-Credentials fails at the receiving entity (e.g. NRF or NF service producer), a "403 Forbidden" response shall be returned with the cause attribute set to "CCA_VERIFICATION_FAILURE".”
 *
 * TS 29.500 V19.7.1 clause 6.7.5.2: “If the verification of the 3gpp-Sbi-Source-NF-Client-Credentials fails at the receiving entity (e.g. NRF or NF service producer), a "403 Forbidden" response shall be returned with the cause attribute set to "SOURCE_NF_CCA_VERIFICATION_FAILURE".”
 *
 * The header is used by a consumer towards the NF service producer, which a request to something that is no API of a service is not, TS 29.500 V19.7.1 Table 5.2.3.2.1-1: “This header may be used by an NF Service Consumer to send Client Credentials Assertion to the NRF or to the NF Service Producer.”
 *
 * The access token and the assertion of one consumer agree:
 *
 * TS 29.500 V19.7.1 clause 6.7.5.2: “If the subject claim (i.e., the NF Instance Id of the NF Service Consumer) in the access token does not match the subject claim in the 3gpp-Sbi-Client-Credentials at the receiving entity (e.g. NRF or NF service producer), a "403 Forbidden" response shall be returned with the cause attribute set to "TOKEN_CCA_MISMATCH".”
 *
 * TS 29.500 V19.7.1 clause 6.7.5.2: “If the sourceNfInstanceId claim (i.e., the NF Instance Id of the Source NF Instance) in the access token does not match the subject claim in the 3gpp-Sbi-Source-NF-Client-Credentials at the receiving entity (e.g. NRF or NF service producer), a "403 Forbidden" response shall be returned with the cause attribute set to "TOKEN_SOURCE_NF_CCA_MISMATCH ".”
 */

#include "ApiDaemonSupport.hh"
#include "CcaTestSupport.hh"

using namespace apitest;

static std::string pemOf(X509 *x)
{
    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, x);
    char *data = nullptr;
    const long len = BIO_get_mem_data(bio, &data);
    std::string pem(data, static_cast<size_t>(len));
    BIO_free(bio);
    return pem;
}

static std::string publicPemOf(EVP_PKEY *key)
{
    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(bio, key);
    char *data = nullptr;
    const long len = BIO_get_mem_data(bio, &data);
    std::string pem(data, static_cast<size_t>(len));
    BIO_free(bio);
    return pem;
}

static const char *const ISSUER = "11111111-2222-4333-8444-555555555555";

/* A request that the API handler itself answered (the Distribution Session does not exist, the 404 of the handler), not refused before it. */
static bool reachedTheHandler(const Reply &r)
{
    const bool ok = r.answered && r.status != 0 && r.status != 401 && r.status != 403 && r.body.find("CCA") == std::string::npos && r.body.find("FAILOVER") == std::string::npos;
    if (!ok) std::printf("      status %ld%s, body %s\n", r.status, r.answered ? "" : " (no answer)", r.body.c_str());
    return ok;
}

static bool forbiddenWith(const Reply &r, const std::string &cause)
{
    const bool ok = r.answered && r.status == 403 && r.header("content-type").find("application/problem+json") != std::string::npos && causeIs(r, cause);
    if (!ok) std::printf("      status %ld%s, body %s\n", r.status, r.answered ? "" : " (no answer)", r.body.c_str());
    return ok;
}

static bool startDaemon(Daemon *&daemon, const std::string &daemon_path, unsigned port, const std::string &settings, const std::string &name)
{
    daemon = new Daemon(daemon_path, configuration(port, settings), name);
    return waitForDaemon(base(port));
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-cca-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_ALL);

    Pki pki;
    const std::string anchors = writeFile("anchors.pem", pemOf(pki.ca));
    const std::string good = sign(pki.leaf_key.key, x5cHeader(pki.leaf), claims(CONSUMER, "\"MBSTF\"", 300, pki));
    const std::string source = sign(pki.leaf_key.key, x5cHeader(pki.source_leaf), claims(SOURCE_NF, "\"MBSTF\"", 300, pki));
    const std::string other = sign(pki.leaf_key.key, x5cHeader(pki.leaf), claims(CONSUMER, "\"SMF\"", 300, pki));
    const auto cca_header = [](const std::string &v) { return "3gpp-Sbi-Client-Credentials: " + v; };
    const auto source_header = [](const std::string &v) { return "3gpp-Sbi-Source-NF-Client-Credentials: " + v; };
    const std::string unknown = "/00000000-0000-0000-0000-000000000001";

    /* The trust anchors of the assertions are the file of mbstf.clientCredentialsTrustAnchors. */
    {
        const unsigned port = freePort();
        Daemon *d = nullptr;
        const bool up = startDaemon(d, daemon_path, port, "  clientCredentialsTrustAnchors: " + anchors + "\n", "anchors");
        check(up, "clientCredentialsTrustAnchors with a PEM file of certificates: the daemon starts");
        if (up) {
            const std::string url = base(port) + unknown;
            check(reachedTheHandler(request("GET", url)), "no assertion: the request reaches the API handler");
            check(reachedTheHandler(request("GET", url, "", {cca_header(good)})), "an assertion that verifies: the request reaches the API handler");
            std::string tampered(good);
            tampered[good.find('.') + 5] = tampered[good.find('.') + 5] == 'A' ? 'B' : 'A';
            check(forbiddenWith(request("GET", url, "", {cca_header(tampered)}), "CCA_VERIFICATION_FAILURE"), "an assertion with a changed payload: 403 and the cause CCA_VERIFICATION_FAILURE");
            check(forbiddenWith(request("POST", base(port), session("3f5c2c1a-7d1e-4b57-9c53-0a1b2c3d4e5f"), {cca_header("garbage")}), "CCA_VERIFICATION_FAILURE"),
                  "an assertion that is no JWS, on the creation of a Distribution Session: 403 and the cause CCA_VERIFICATION_FAILURE");
            check(forbiddenWith(request("GET", url, "", {cca_header(other)}), "CCA_VERIFICATION_FAILURE"), "an assertion for the audience SMF: 403 and the cause CCA_VERIFICATION_FAILURE");
            check(reachedTheHandler(request("GET", url, "", {cca_header(good), source_header(source)})), "an assertion and a source NF assertion that verify: the request reaches the API handler");
            check(forbiddenWith(request("GET", url, "", {cca_header(good), source_header("garbage")}), "SOURCE_NF_CCA_VERIFICATION_FAILURE"),
                  "a source NF assertion that does not verify: 403 and the cause SOURCE_NF_CCA_VERIFICATION_FAILURE");
            check(reachedTheHandler(request("GET", std::string("http://") + API_HOST + ":" + std::to_string(port) + "/notify/v1/no-such-session/no-such-key", "", {cca_header("garbage")})),
                  "a request to something that is no API of a service, with an assertion that does not verify, is left to its handler");
        }
        delete d;
    }

    /* The access token and the assertion of one consumer agree, or the request is refused. */
    {
        const std::string pub = writeFile("nrf-pub.pem", publicPemOf(pki.ca_key.key));
        const unsigned port = freePort();
        Daemon *d = nullptr;
        const std::string settings = "  clientCredentialsTrustAnchors: " + anchors + "\n  oauth2:\n    require_token: true\n    issuer: " + std::string(ISSUER) + "\n    issuer_public_key: " + pub + "\n";
        const bool up = startDaemon(d, daemon_path, port, settings, "token");
        check(up, "an access token required and trust anchors: the daemon starts");
        if (up) {
            const std::string url = base(port) + unknown;
            const long now = static_cast<long>(pki.now);
            const auto token = [&](const std::string &sub, const std::string &source_nf) {
                std::string payload = "{\"iss\":\"" + std::string(ISSUER) + "\",\"sub\":\"" + sub + "\",\"aud\":\"MBSTF\",\"scope\":\"nmbstf-distsession\",\"iat\":" + std::to_string(now) +
                                      ",\"exp\":" + std::to_string(now + 300);
                if (!source_nf.empty()) payload += ",\"sourceNfInstanceId\":\"" + source_nf + "\"";
                payload += "}";
                return "Authorization: Bearer " + sign(pki.ca_key.key, "{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"nrf-key-1\"}", payload);
            };
            check(reachedTheHandler(request("GET", url, "", {token(CONSUMER, ""), cca_header(good)})), "an access token and an assertion of the same subject: the request reaches the API handler");
            check(forbiddenWith(request("GET", url, "", {token(OTHER_NF, ""), cca_header(good)}), "TOKEN_CCA_MISMATCH"), "an access token of another subject than the assertion: 403 and the cause TOKEN_CCA_MISMATCH");
            check(reachedTheHandler(request("GET", url, "", {token(CONSUMER, SOURCE_NF), cca_header(good), source_header(source)})),
                  "a sourceNfInstanceId of the access token that is the subject of the source NF assertion: the request reaches the API handler");
            check(forbiddenWith(request("GET", url, "", {token(CONSUMER, OTHER_NF), cca_header(good), source_header(source)}), "TOKEN_SOURCE_NF_CCA_MISMATCH"),
                  "a sourceNfInstanceId of the access token that is not the subject of the source NF assertion: 403 and the cause TOKEN_SOURCE_NF_CCA_MISMATCH");
            const Reply no_token = request("GET", url, "", {cca_header(good)});
            check(no_token.answered && no_token.status == 401, "an assertion without an access token where one is required: the 401 of the access token comes first");
        }
        delete d;
    }

    /* Without trust anchors nothing verifies. */
    {
        const unsigned port = freePort();
        Daemon *d = nullptr;
        const bool up = startDaemon(d, daemon_path, port, "", "noanchors");
        check(up, "no trust anchors: the daemon starts");
        if (up) {
            const std::string url = base(port) + unknown;
            check(reachedTheHandler(request("GET", url)), "no trust anchors, no assertion: the request reaches the API handler");
            check(forbiddenWith(request("GET", url, "", {cca_header(good)}), "CCA_VERIFICATION_FAILURE"), "no trust anchors, an assertion: 403 and the cause CCA_VERIFICATION_FAILURE, as it cannot be verified");
        }
        delete d;
    }

    /* A file that holds no certificate is refused at start. */
    {
        const unsigned port = freePort();
        const std::string empty = writeFile("empty.pem", "not a certificate\n");
        Daemon d(daemon_path, configuration(port, "  clientCredentialsTrustAnchors: " + empty + "\n"), "emptyanchors");
        check(d.stoppedWithin(10s), "a trust anchors file that holds no certificate: the daemon does not start");
        check(d.log().find("clientCredentialsTrustAnchors") != std::string::npos, "the log names the setting that cannot be used");
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
