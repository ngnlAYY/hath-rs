# syntax=docker/dockerfile:1

# 运行阶段里的程序从哪一个阶段来：默认是构建阶段，见运行阶段前面的 product。
ARG PRODUCT=builder

# 两个阶段用同一个基础镜像。程序是静态链接的，运行阶段换成别的基础镜像也起得来；留着 Debian 是
# 为了那里有建用户、建目录的工具，进容器里看的时候也有 shell。嵌进程序的 glibc 是构建阶段这一版
# Debian 的：要用上它的修复，得拉新的基础镜像（docker build --pull）重新构建。
FROM debian:trixie-slim AS base

# 构建。工具链的版本和构建命令都不写在这里：mise 按仓库里的 mise.toml、mise.lock 和
# rust-toolchain.toml 装好工具链，再执行 build 任务。mise 自己也固定在一版上：同一份源码
# 隔多久再构建，用的都是同一个 mise。升级时改下面的标签；它不能比 mise.toml 的 min_version
# 旧，旧了 mise 会拒绝执行。
#
# build 任务做的是按剖面优化的构建：中途要把一个插了桩的程序练一遍，访客和服务器都是假的，
# 只在本机回环上，用不着外面的网络。
FROM base AS builder
# ca-certificates 和 curl：mise 经 rustup 的安装脚本下载工具链时要用；
# gcc 和 libc6-dev：链接（静态链接要的 glibc 静态库在 libc6-dev 里），以及编译依赖里的 C 代码。
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=jdxcode/mise:2026.11.12 /usr/local/bin/mise /usr/local/bin/mise
WORKDIR /src
COPY mise.toml mise.lock rust-toolchain.toml ./
RUN mise trust && mise install --locked
COPY . .
# 构建的是这个阶段所在的平台的程序（mise.toml 的 build 任务构建本机的）：多平台的镜像各在自己的
# 平台上构建，target 的缓存也各用各的
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/src/target,id=hath-rs-target-$TARGETARCH \
    mise run build \
    && cp "target/$(mise exec -- rustc --print host-tuple)/release/hath-rs" /usr/local/bin/hath-rs

# 运行阶段从这里取程序。发布的镜像（.github/workflows/image.yml）用的是已经构建好、附在 Release 上的
# 那个程序：--build-arg PRODUCT=prebuilt --build-context prebuilt=<目录>，目录里放好
# usr/local/bin/hath-rs。那样上面的构建阶段没有谁引用，整个跳过：程序不用再构建一遍，镜像里的同
# Release 上的是同一个；没有现成构建机的 CPU（armv7、riscv64，mise 的镜像也没有这两种）也做得出镜像。
# 不能直接拿 --build-context builder=<目录> 顶替构建阶段：BuildKit 照样去找构建阶段用到的 mise 镜像，
# 在 armv7、riscv64 上找不到就失败。
FROM ${PRODUCT} AS product

# 运行。出站 TLS 用的根证书编译在程序里，镜像里不必装 ca-certificates。
FROM base
RUN useradd --uid 1000 --user-group --no-create-home hath \
    && install --directory --owner=hath --group=hath /hath
COPY --from=product /usr/local/bin/hath-rs /usr/local/bin/hath-rs
USER hath
# glibc 的分配器给每个线程各开一块地盘（arena），用过的内存留在各自那一块里不还给系统。
# 限成两块：实测 500 条连接同时下载时，内存的峰值和事后占着不还的部分都少四分之一左右。
ENV MALLOC_ARENA_MAX=2
# data、cache、tmp、download、log 这几个默认目录都相对于工作目录，放在同一个卷里：
# 临时文件收进缓存时只用改名，不用复制
WORKDIR /hath
VOLUME /hath
# 停下来要收尾，最长四十多秒，而 docker stop 默认只等 10 秒：运行容器时要放宽，见 ops/README.md
ENTRYPOINT ["hath-rs"]
