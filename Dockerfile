FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential ca-certificates curl xz-utils && rm -rf /var/lib/apt/lists/*
RUN set -eu; arch=$(uname -m); case "$arch" in \
 x86_64) sha=cf0d1dc00dbccc0bc63ec0bdb3da8bafe3e969cb3fbfa36dc5e6205467a50fea ;; \
 aarch64) sha=480fe52727ce7372f0b2597c24e462bb3f25d1dc534a05c3e003cf7254e69153 ;; \
 *) exit 1 ;; esac; \
 curl -fsSL "https://static.rust-lang.org/dist/2026-11-27/rust-1.100.1-$arch-unknown-linux-gnu.tar.xz" -o rust.tar.xz; \
 echo "$sha  rust.tar.xz" | sha256sum -c -; mkdir rust; tar -xJf rust.tar.xz -C rust --strip-components=1; \
 ./rust/install.sh --components=rustc,rust-std-$arch-unknown-linux-gnu,cargo; rm -rf rust rust.tar.xz
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release --bins

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /data/attachments /data/thumbnails /run/hina \
 && chown -R 17840:17840 /data /run/hina
LABEL org.opencontainers.image.source="https://github.com/yrmuq/hina-server" org.opencontainers.image.licenses="GPL-3.0"
COPY --from=build /src/target/release/hina-server /src/target/release/hina-mcp /usr/local/bin/
COPY --chmod=0555 db-init.sh /usr/local/bin/hina-db-init
ENV HINA_DATA_DIR=/data \
    HINA_STORAGE_BACKEND=local \
    HINA_PUBLISHED_BIND=127.0.0.1 \
    HINA_PUBLIC=0.0.0.0:17840 \
    HINA_PANEL=0.0.0.0:17841
VOLUME ["/data"]
USER 17840:17840
ENTRYPOINT ["/usr/local/bin/hina-server"]
