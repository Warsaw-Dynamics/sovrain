# Build context is this directory.
FROM docker.io/library/rust:1.99-alpine AS build

RUN apk add --no-cache musl-dev gcc g++ make cmake perl

WORKDIR /src
COPY assets/static /src/assets/static
COPY assets/idp-theme /src/assets/idp-theme
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY migrations ./migrations
COPY templates ./templates
COPY vendor ./vendor
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
 && cp target/release/idp /sovrain \
 && ! ldd /sovrain 2>/dev/null | grep -q '=>'

FROM scratch
COPY --from=build /sovrain /sovrain
ENTRYPOINT ["/sovrain"]
