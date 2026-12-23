/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the answer to a request whose handling failed in the MBSTF, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (ProjectTrackers #451, Distribution Session control in the MBSTF), the part of it that is the HTTP status 500.
 *
 * TS 29.581 V19.3.0 clause 6.1.7.1: “Protocol errors and application errors specified in table 5.2.7.2-1 of 3GPP TS 29.500 [4] shall be supported for an HTTP method if the corresponding HTTP status codes are specified as mandatory for that HTTP method in table 5.2.7.1-1 of 3GPP TS 29.500 [4].”
 *
 * TS 29.500 V19.7.1 clause 5.2.7.2: “A NF acting as an HTTP server shall be able to generate HTTP status codes specified in clause 5.2.7.1 per indicated HTTP method.”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “INSUFFICIENT_RESOURCES | 500 Internal Server Error | The request is rejected due to insufficient resources.”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “UNSPECIFIED_NF_FAILURE | 500 Internal Server Error | The request is rejected due to unspecified reason at the NF.”
 *
 * The MBSTF answered a failure of its own with the cause SYSTEM_FAILURE in two places, and a request that failed with an exception that no handler
 * caught was not answered at all: the exception ended the process. serverFailureCause() gives the cause of such an exception (INSUFFICIENT_RESOURCES
 * for a resource that ran out, UNSPECIFIED_NF_FAILURE for the rest, for which no other cause fits) and answerEscapedFailures() makes the answer once,
 * which the event handler of the daemon does for each request of the SBI servers. No request that the real daemon takes is known to end in such an
 * exception, so the test is on those two functions and on the record of the stream that is answered, which keeps a request that was answered from
 * being answered again; the daemon itself has no input that reaches them.
 *
 * With the option --old-behaviour the stand-in of the code before the change is used: an exception that escapes the handling is not caught and
 * nothing answers it, which the checks that expect an answer must refuse.
 */

#include <cerrno>
#include <cstdio>
#include <functional>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>

#include "common.hh"
#include "ServerFailure.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using fiveg_mag_reftools::ProblemCause;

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

struct Answered {
    int times = 0;
    std::string cause;
    int status = 0;
    std::string failure;
};

/* The code before the change: nothing catches the exception, so nothing answers it. */
static bool run(const std::function<bool()> &process, Answered &answered, bool &escaped)
{
    escaped = false;
    const auto answer = [&answered](const ProblemCause &cause, const std::string &failure) {
        answered.times++;
        answered.cause = cause.cause();
        answered.status = cause.statusCode();
        answered.failure = failure;
    };
    try {
        if (g_old_behaviour) return process();
        return answerEscapedFailures(process, answer);
    } catch (...) {
        escaped = true;
        return false;
    }
}

static void the_cause_of_an_exception()
{
    if (g_old_behaviour) {
        check(false, "the cause of an exception is known");
        return;
    }
    check(serverFailureCause(std::bad_alloc()) == ProblemCause::INSUFFICIENT_RESOURCES, "an allocation that fails is INSUFFICIENT_RESOURCES");
    for (const int error : {ENOMEM, ENOBUFS, EMFILE, ENFILE, ENOSPC, EAGAIN}) {
        const std::system_error failure(error, std::generic_category(), "resource");
        check(serverFailureCause(failure) == ProblemCause::INSUFFICIENT_RESOURCES,
              "a system error for a resource that ran out (errno " + std::to_string(error) + ") is INSUFFICIENT_RESOURCES");
    }
    const std::system_error denied(EACCES, std::system_category(), "denied");
    check(serverFailureCause(denied) == ProblemCause::UNSPECIFIED_NF_FAILURE, "another system error is UNSPECIFIED_NF_FAILURE");
    check(serverFailureCause(std::runtime_error("x")) == ProblemCause::UNSPECIFIED_NF_FAILURE, "a runtime error is UNSPECIFIED_NF_FAILURE");
    check(serverFailureCause(std::logic_error("x")) == ProblemCause::UNSPECIFIED_NF_FAILURE, "so is a logic error");
    check(ProblemCause::INSUFFICIENT_RESOURCES.statusCode() == 500 && ProblemCause::UNSPECIFIED_NF_FAILURE.statusCode() == 500,
          "both causes are HTTP status 500");
}

static void a_failure_that_nothing_caught_is_answered_once()
{
    {
        Answered answered;
        bool escaped = false;
        const bool result = run([]() -> bool { throw std::runtime_error("a handler that failed"); }, answered, escaped);
        check(!escaped, "an exception that escapes the handling of a request does not escape the event handler");
        check(result && answered.times == 1 && answered.cause == "UNSPECIFIED_NF_FAILURE" && answered.status == 500,
              "it is answered once with 500 and UNSPECIFIED_NF_FAILURE");
        check(answered.failure == "a handler that failed", "and the answer is given the text of the exception, for the log");
    }
    {
        Answered answered;
        bool escaped = false;
        run([]() -> bool { throw std::bad_alloc(); }, answered, escaped);
        check(!escaped && answered.times == 1 && answered.cause == "INSUFFICIENT_RESOURCES" && answered.status == 500,
              "memory that runs out is answered with 500 and INSUFFICIENT_RESOURCES");
    }
    {
        Answered answered;
        bool escaped = false;
        run([]() -> bool { throw 42; }, answered, escaped);
        check(!escaped && answered.times == 1 && answered.cause == "UNSPECIFIED_NF_FAILURE", "so is a throw of something that is not an exception");
    }
}

static void a_request_that_is_handled_is_not_answered_by_the_guard()
{
    Answered answered;
    bool escaped = false;
    bool result = run([]() { return true; }, answered, escaped);
    check(result && answered.times == 0 && !escaped, "an event that was handled is handled, and nothing is sent");
    result = run([]() { return false; }, answered, escaped);
    check(!result && answered.times == 0 && !escaped, "an event that is not this handler's is left for the next, and nothing is sent");
}

static void a_request_that_was_answered_is_not_answered_again()
{
    if (g_old_behaviour) {
        check(false, "the record of the answered stream is kept");
        return;
    }
    int stream_a = 0, stream_b = 0;
    AnsweredStream::clear();
    check(!AnsweredStream::is(&stream_a), "before an answer no stream is recorded as answered");
    AnsweredStream::record(&stream_a);
    check(AnsweredStream::is(&stream_a) && !AnsweredStream::is(&stream_b), "the stream that was answered is, another is not");
    AnsweredStream::clear();
    check(!AnsweredStream::is(&stream_a), "and the record is cleared for the next request");
    check(!AnsweredStream::is(nullptr), "no stream is not an answered stream");
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;
    }

    the_cause_of_an_exception();
    a_failure_that_nothing_caught_is_answered_once();
    a_request_that_is_handled_is_not_answered_by_the_guard();
    a_request_that_was_answered_is_not_answered_again();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
