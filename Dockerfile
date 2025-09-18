# syntax=docker/dockerfile:1
FROM rust:1.79 as builder
WORKDIR /src
ENV CARGO_TERM_COLOR=never
COPY rust-toolchain.toml ./
COPY Cargo.toml ./
COPY core/Cargo.toml core/Cargo.toml
COPY app/Cargo.toml app/Cargo.toml
RUN cargo fetch --locked || true
COPY . .
RUN cargo build --release --locked --frozen

FROM debian:stable-slim as runner
WORKDIR /app
COPY --from=builder /src/target/release/app /app/pksec
ENTRYPOINT ["/app/pksec"]
