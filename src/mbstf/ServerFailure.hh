#ifndef MBSTF_SERVER_FAILURE_HH
#define MBSTF_SERVER_FAILURE_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the answer to a request whose handling failed in the MBSTF
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * Licensed under the License terms and conditions for use, reproduction, and
 * distribution of 5G-MAG software (the "License").  You may not use this file
 * except in compliance with the License.  You may obtain a copy of the License at
 * https://www.5g-mag.com/reference-tools.  Unless required by applicable law or
 * agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied.
 *
 * See the License for the specific language governing permissions and limitations
 * under the License.
 */

#include <cerrno>
#include <exception>
#include <new>
#include <string>
#include <system_error>

#include "common.hh"
#include "openapi/model/ProblemCause.hh"

MBSTF_NAMESPACE_START

/** The cause that an exception, which no handler of a request caught, is answered with: INSUFFICIENT_RESOURCES when a resource ran out (memory,
 * buffers, descriptors, threads or space), UNSPECIFIED_NF_FAILURE for the rest, for which no other cause fits. Both are HTTP status 500.
 * Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.7.2.
 */
inline const fiveg_mag_reftools::ProblemCause &serverFailureCause(const std::exception &failure)
{
    if (dynamic_cast<const std::bad_alloc*>(&failure)) return fiveg_mag_reftools::ProblemCause::INSUFFICIENT_RESOURCES;
    if (const auto *error = dynamic_cast<const std::system_error*>(&failure)) {
        const auto &code = error->code();
        if (code.category() == std::generic_category() || code.category() == std::system_category()) {
            switch (code.value()) {
            case ENOMEM:
            case ENOBUFS:
            case EMFILE:
            case ENFILE:
            case ENOSPC:
            case EAGAIN:
                return fiveg_mag_reftools::ProblemCause::INSUFFICIENT_RESOURCES;
            default:
                break;
            }
        }
    }
    return fiveg_mag_reftools::ProblemCause::UNSPECIFIED_NF_FAILURE;
}

/** The stream that the request being handled has been answered on, kept so that a request that is answered is not answered a second time.
 * It is kept per thread: the requests of the SBI servers are handled on the one thread of the event loop.
 */
class AnsweredStream {
public:
    static void clear() { s_stream = nullptr; }
    static void record(const void *stream) { s_stream = stream; }
    static bool is(const void *stream) { return stream && s_stream == stream; }

private:
    static inline thread_local const void *s_stream = nullptr;
};

/** Runs process() and, when an exception escapes it, calls answer() once with the cause and a text of the exception; the event is then taken to
 * be dealt with. Without it an exception that nothing caught ended the process and the request was never answered.
 *
 * @return What process() returned, or true after a failure.
 */
template <class Process, class Answer>
bool answerEscapedFailures(Process &&process, Answer &&answer)
{
    try {
        return process();
    } catch (const std::exception &failure) {
        answer(serverFailureCause(failure), std::string(failure.what()));
    } catch (...) {
        answer(fiveg_mag_reftools::ProblemCause::UNSPECIFIED_NF_FAILURE, std::string("an exception that is not a std::exception"));
    }
    return true;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_SERVER_FAILURE_HH */
