# Build context is this directory.

FROM docker.io/library/rust:1.99-bookworm AS build

WORKDIR /src
COPY assets/static /src/assets/static
COPY assets/idp-theme /src/assets/idp-theme
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY migrations ./migrations
COPY templates ./templates
COPY vendor ./vendor
ARG CARGO_FEATURES=""
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --features "$CARGO_FEATURES" \
 && cp target/release/idp /idp

# ---- runtime ---------------------------------------------------------------
FROM docker.io/library/debian:bookworm-slim

# curl backs the HTTP health check on /ready, which the container runtime runs with sh inside the container.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /data

COPY --from=build /idp /usr/local/bin/idp
COPY LICENSE NOTICE THIRD-PARTY-NOTICES.md /usr/share/doc/sovrain/

ENV SPRING_PROFILES_ACTIVE=selfhost

EXPOSE 8080 8443
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/idp"]
