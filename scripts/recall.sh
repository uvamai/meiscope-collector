#!/bin/sh
# Run before each release. The seeded-estate recall test plants a closed estate
# of known servers and certificates on loopback, runs the probe over it and
# prints the fraction found (found / seeded). It fails below 1.0, so a release
# that cannot find the whole estate does not go out.
set -eu
MEISCOPE_RECALL_STRICT=1 go test -count=1 -v -run '^TestSeededEstateRecall$' ./pkg/probe/
