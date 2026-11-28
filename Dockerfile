# syntax=docker/dockerfile:1

# 构建。工具链的版本只写在 rust-toolchain.toml 里：基础镜像自带的版本与它不同时，
# rustup 按这个文件把固定的那一版装上。
FROM rust:1.100-slim-bookworm AS builder
WORKDIR /src
COPY rust-toolchain.toml ./
RUN rustup toolchain install --no-self-update
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin hath-rs \
    && cp target/release/hath-rs /usr/local/bin/hath-rs

# 运行。出站 TLS 用的根证书编译在程序里，镜像里不必装 ca-certificates。
FROM debian:bookworm-slim
RUN useradd --uid 1000 --user-group --no-create-home hath \
    && install --directory --owner=hath --group=hath /hath
COPY --from=builder /usr/local/bin/hath-rs /usr/local/bin/hath-rs
USER hath
# data、cache、tmp、download 这几个默认目录都相对于工作目录，放在同一个卷里：
# 临时文件收进缓存时只用改名，不用复制
WORKDIR /hath
VOLUME /hath
ENTRYPOINT ["hath-rs"]
