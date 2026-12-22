# tailsuite's container image (decision 0045). The static distroless base
# has CA certificates and runs as nonroot; it has no shell and no OpenTofu.
# The binary is built by GoReleaser under dist/ and embeds the UI, templates,
# shipped tofu and the node agent for linux/amd64 and linux/arm64.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="tailsuite" \
      org.opencontainers.image.description="Prove what your tailnet allows, with real traffic in a local lab" \
      org.opencontainers.image.source="https://github.com/bulkhead-labs/tailsuite" \
      org.opencontainers.image.url="https://github.com/bulkhead-labs/tailsuite" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY dist/tailsuite_linux_${TARGETARCH}_*/tailsuite /tailsuite

ENTRYPOINT ["/tailsuite"]
