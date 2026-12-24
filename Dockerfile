# SPDX-License-Identifier: AGPL-3.0-or-later
# One program, one image; each container picks its part: `porter serve FILE`, `porter jellyfin FILE`.
# A static build shipped alone: no shell, no package manager. Certificates for the mail server are built in.
FROM docker.io/library/rust:1-alpine AS build
RUN apk add --no-cache musl-dev build-base
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p porter && mkdir /out && cp target/release/porter /out/

FROM scratch
COPY --from=build /out/ /usr/local/bin/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/porter"]
CMD ["serve", "/config/porter.json"]
