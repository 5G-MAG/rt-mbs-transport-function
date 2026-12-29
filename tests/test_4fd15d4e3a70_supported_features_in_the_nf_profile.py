#!/usr/bin/env python3
"""
Test of the supported features that the MBSTF registers for its Nmbstf-distsession service (row 4fd15d4e3a70 of card 451). The test starts the real
open5gs-mbstfd with an NRF that is a small HTTP/2 server of the test, takes the NF profile that the MBSTF sends to it and reads the service entry of the
Nmbstf-distsession API.

Usage: test_4fd15d4e3a70_supported_features_in_the_nf_profile.py <path of open5gs-mbstfd>
"""
#
# TS 29.581 V19.3.0 clause 6.1.8: "The optional features in table 6.1.8-1 are defined for the Nmbstf-distsession API. They shall be negotiated using the extensibility mechanism defined in clause 6.6 of 3GPP TS 29.500 [4]."
# TS 29.581 V19.3.0 Table 6.1.8-1: "| |"
#
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import H2cReceiver, Daemon, check, summary  # noqa: E402


def test_4fd15d4e3a70_the_service_is_registered_with_no_optional_feature(profile):
    listed = list(profile.get("nfServiceList", {}).values())
    services = [s for s in listed if s.get("serviceName") == "nmbstf-distsession"]
    check(len(services) == 1, "4fd15d4e3a70: the NF profile has the service entry nmbstf-distsession (got %s)" % [s.get("serviceName") for s in listed])
    features = (services[0].get("supportedFeatures") if services else None)
    # table 6.1.8-1 is empty: no feature number is defined, so the bit mask of the supported features has no bit set
    check(features is not None and int(features, 16) == 0, "4fd15d4e3a70: its supportedFeatures is the empty bit mask, as the empty table 6.1.8-1 says (got %s)" % features)


def main():
    nrf = H2cReceiver(status=200)
    daemon = Daemon(sys.argv[1], prefix="mbstf-features-", nrf_port=nrf.port)
    try:
        got = nrf.wait_for(1, 20)
        check(got, "the MBSTF sends its NF profile to the NRF")
        profile = next((b for b in nrf.notifications() if b), None) if got else None
        check(profile is not None, "the profile is a JSON document")
        if profile:
            test_4fd15d4e3a70_the_service_is_registered_with_no_optional_feature(profile)
    finally:
        daemon.stop()
        nrf.close()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
