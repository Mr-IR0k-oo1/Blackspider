# comm-agent (Rust): cleaner + intent-listener.

FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked --bins

FROM debian:trixie-slim
# Fixed UID so the host's agent_output/ can be chowned to it (see README).
RUN useradd --system --no-create-home --uid 10001 agent
WORKDIR /agent

COPY --from=build /src/target/release/cleaner /src/target/release/intent-listener /usr/local/bin/
COPY run.sh /agent/run.sh
# Runtime assets: models/minilm, trained_models/classifier.json, data/*.json
COPY assets/ /agent/

USER agent
CMD ["sh", "/agent/run.sh"]
