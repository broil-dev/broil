# The web app, with the shared code from the project root.
FROM oven/bun:1.3.5-slim@sha256:6111acec4c5a703f2069d6e681967c047920ff2883e7e5a5e64f4ac95ddeb27f
WORKDIR /app
COPY --from=reference-root shared /app/shared
COPY server.ts /app/services/web/
COPY public /app/services/web/public
USER bun
CMD ["bun", "services/web/server.ts"]
