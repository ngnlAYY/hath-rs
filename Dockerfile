# syntax=docker/dockerfile:1

# 默认从源码构建；发布镜像传 PRODUCT=prebuilt --build-context prebuilt=<目录> 以复用 Release 二进制。
ARG PRODUCT=builder

FROM debian:trixie-slim AS base

FROM base AS builder
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
# 版本须 >= mise.toml 的 min_version。
COPY --from=jdxcode/mise:2026.11.12 /usr/local/bin/mise /usr/local/bin/mise
WORKDIR /src
COPY mise.toml mise.lock rust-toolchain.toml ./
RUN mise trust && mise install --locked
COPY . .
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/src/target,id=hath-rs-target-$TARGETARCH \
    mise run build \
    && cp "target/$(mise exec -- rustc --print host-tuple)/release/hath-rs" /usr/local/bin/hath-rs

# 使用独立 product 阶段，使 PRODUCT=prebuilt 时完全跳过 builder（避免在 armv7/riscv64 上拉取 mise 镜像）。
FROM ${PRODUCT} AS product

FROM base
RUN useradd --uid 1000 --user-group --no-create-home hath \
    && install --directory --owner=hath --group=hath /hath
COPY --from=product /usr/local/bin/hath-rs /usr/local/bin/hath-rs
USER hath
# 限制 glibc arena 数以降低高并发下载时的内存峰值。
ENV MALLOC_ARENA_MAX=2
WORKDIR /hath
VOLUME /hath
# 优雅退出最长约 44s，运行容器时需放宽 stop-timeout（见 ops/README.md）。
ENTRYPOINT ["hath-rs"]
