# comm-agent: `blackspider run` (cleaner + intent listener).

FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY data ./data
COPY fixtures ./fixtures
COPY deploy/persona ./deploy/persona
RUN cargo build --release --locked --bin blackspider

FROM debian:trixie-slim
# Fixed UID so the host's agent_output/ can be chowned to it (see README).
# GID 10001 matches the honeypot's "telemetry" group, which may read its logs.
RUN groupadd --gid 10001 agent && useradd --system --no-create-home --uid 10001 --gid 10001 agent
WORKDIR /agent

COPY --from=build /src/target/release/blackspider /usr/local/bin/blackspider
# Runtime assets: models/minilm, trained_models/classifier.json, data/*.json
COPY assets/ /agent/

USER agent
CMD ["blackspider", "run"]
