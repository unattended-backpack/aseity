# The signer's image: `pqsa`, which holds a leanSPHINCS secret and signs 32-byte
# hashes with it.
#
# `make image` builds it and `make verify-image` checks it. It needs no network
# and is run with none (`make run-image`, and SIGNER=docker for every
# operation), as the user who owns the key, with the key's folder mounted
# read-only at /keys.

# Retrieve a specified image for building.
ARG BUILD_IMAGE=rust:1.100.1-slim-trixie

# Retrieve a specified image for final container runtime.
ARG RUNTIME_IMAGE=debian:trixie-slim

# Build from the base image.
FROM ${BUILD_IMAGE} AS builder
# The context is pcs's root (`make image`): the signer's leanSPHINCS and Keccak-256 are pcs's vendored crates, reached
# from ark/ by path, so both keep their places. Dockerfile.dockerignore lets in only what the signer builds from.
WORKDIR /pqsa/ark
COPY ark/Cargo.toml ark/Cargo.lock ark/rust-toolchain.toml ./
COPY ark/crates/ crates/
COPY vendor/leanVM/Cargo.toml vendor/leanVM/LICENSE-MIT vendor/leanVM/LICENSE-APACHE /pqsa/vendor/leanVM/
COPY vendor/leanVM/crates/keccak256/ /pqsa/vendor/leanVM/crates/keccak256/
COPY vendor/leanVM/crates/lean_sphincs/ /pqsa/vendor/leanVM/crates/lean_sphincs/

# Build from source, keeping Cargo's downloads and build cache between builds.
# Every source is made new before it is built, and the binary required to be
# newer than this step's beginning: Cargo takes a source for unchanged while it
# is older than what it built last, and the build cache outlives the build.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
  --mount=type=cache,id=pqsa-target,target=/pqsa/ark/target \
  touch /pqsa/began && \
  find /pqsa/ark/Cargo.toml /pqsa/ark/crates /pqsa/vendor -type f -exec touch {} + && \
  cargo build --release --locked -p pqsa && \
  { [ /pqsa/ark/target/release/pqsa -nt /pqsa/began ] || { echo "ERROR: cargo built no binary anew from these sources." >&2; exit 1; }; } && \
  mkdir -p /out && cp /pqsa/ark/target/release/pqsa /out/

# Prepare a runtime container.
FROM ${RUNTIME_IMAGE} AS runtime

# OCI image labels for metadata and documentation.
LABEL org.opencontainers.image.title="pqsa"
LABEL org.opencontainers.image.description="The leanSPHINCS signer of a post-quantum Ethereum account."

# Prepare specific non-root user for security.
ARG PQSA_UID=10001
RUN useradd --no-log-init --uid ${PQSA_UID} --create-home --shell /bin/sh pqsa

COPY --from=builder /out/pqsa /usr/local/bin/pqsa
USER pqsa
WORKDIR /keys
ENTRYPOINT ["pqsa"]
