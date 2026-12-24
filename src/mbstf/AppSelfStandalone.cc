/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: no MBSTF application, for what links the MBS AS server alone
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

/* The MBS AS server reaches the helpers of utilities.cc, one of which (the path MTU of a FLUTE session) asks for the MBSTF application. The standalone MBS
 * AS (open5gs-mbsasd) and the tests of the MBS AS server link without App.cc, so they take this definition in its place: they never call that helper. */

#include <stdexcept>

#include "common.hh"
#include "App.hh"

MBSTF_NAMESPACE_START

const App &App::self()
{
    throw std::runtime_error("There is no MBSTF application in this program");
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
