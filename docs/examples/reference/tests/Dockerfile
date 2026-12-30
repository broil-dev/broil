# The test image: every suite and the sources they test, under /work. In dev, scripts/run-suite.sh mounts the
# working tree over these copies.
FROM oven/bun:1.3.5-slim@sha256:6111acec4c5a703f2069d6e681967c047920ff2883e7e5a5e64f4ac95ddeb27f
WORKDIR /work
COPY --from=reference-root shared /work/shared
COPY --from=reference-root services /work/services
COPY . /work/tests
