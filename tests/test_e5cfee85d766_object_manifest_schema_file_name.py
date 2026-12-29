#!/usr/bin/env python3
"""
Test that the MBSTF takes the JSON object manifest model from the schema file of the specification by its file name (row e5cfee85d766, card 280). The build generates
the model classes that the object manifest handler parses a manifest into from the OpenAPI file that the generator script names, so the test reads that script, as the
build does, and the pinned Release 19 specification files, which are the schema whose file name is required, and sees that they agree and that the schema has the
object manifest that the handler uses.

Usage: test_e5cfee85d766_object_manifest_schema_file_name.py
"""
#
# TS 26.517 V19.3.0 clause D.1: “Below is the formal syntax of the JSON-based object manifest for use with the Object Collection or Object Carousel operating mode. The schema shall have the filename "TS26517_MBSObjectManifest.yaml".”
#
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import OPENAPI_26517_MANIFEST, check, summary  # noqa: E402

SCHEMA_FILE_NAME = "TS26517_MBSObjectManifest.yaml"
GENERATOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "mbstf", "generator-mbstf")


def apis_that_the_generator_builds():
    with open(GENERATOR) as f:
        for line in f:
            found = re.match(r'^default_apis="([^"]*)"', line)
            if found:
                return found.group(1).split()
    return []


def test_e5cfee85d766_the_object_manifest_model_is_built_from_the_schema_file_of_that_name():
    apis = apis_that_the_generator_builds()
    check(SCHEMA_FILE_NAME[:-5] in apis,
          "e5cfee85d766: the generator of the models of the MBSTF builds the object manifest from the schema whose file name is %s (it builds %s)" % (SCHEMA_FILE_NAME, " ".join(apis)))
    check(os.path.basename(OPENAPI_26517_MANIFEST) == SCHEMA_FILE_NAME and os.path.isfile(OPENAPI_26517_MANIFEST),
          "e5cfee85d766: and the schema of the pinned specification is the file of that name (%s)" % os.path.basename(OPENAPI_26517_MANIFEST))
    with open(OPENAPI_26517_MANIFEST) as f:
        schema = f.read()
    check(re.search(r"^    ObjectManifest:\s*$", schema, re.M) is not None and "objects:" in schema,
          "e5cfee85d766: that file holds the ObjectManifest object with its objects, which are what the manifest handler of the MBSTF reads")


def main():
    test_e5cfee85d766_the_object_manifest_model_is_built_from_the_schema_file_of_that_name()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
