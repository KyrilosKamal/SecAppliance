# SecAppliance v4.0.1 — Rust-native image. No Python anywhere in the build.
FROM rust:1.89-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY config/ config/
RUN cargo build --release --workspace --locked && \
    cp target/release/secappliance /usr/local/bin/secappliance

FROM debian:bookworm-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends openssh-client ca-certificates openssl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --create-home scanner && \
    install -d -o scanner -g scanner /app
COPY --from=build /usr/local/bin/secappliance /usr/local/bin/secappliance
COPY config/ /opt/secappliance/config/
WORKDIR /app
USER scanner
ENV SECAPPLIANCE_CONFIG_DIR=/opt/secappliance/config
ENTRYPOINT ["secappliance"]
CMD ["scan", "--help"]
