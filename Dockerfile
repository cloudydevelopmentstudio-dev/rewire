FROM rust:1-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:stable-slim
RUN useradd -r app
COPY --from=build /src/target/release/rewire /usr/local/bin/rewire
USER app
ENTRYPOINT ["rewire"]
