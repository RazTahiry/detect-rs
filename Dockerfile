# detect-rs agent
# NOTE: the agent inspects /proc (processes and TCP connections). Run it with
# host PID namespace visibility, e.g. `docker run --pid=host ...`, otherwise
# it will only see the container's own processes.

FROM rust:1-bookworm AS build
WORKDIR /build
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN groupadd --system detect && useradd --system -g detect detect \
    && mkdir -p /var/lib/detect /app \
    && chown -R detect:detect /var/lib/detect
WORKDIR /app
COPY --from=build /build/target/release/detect-agent /usr/local/bin/detect-agent
COPY rules /app/rules
COPY config /app/config
USER detect
VOLUME ["/var/lib/detect"]
ENTRYPOINT ["detect-agent", "--rules", "/app/rules", "--db", "/var/lib/detect/detect.db"]
