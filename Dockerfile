FROM rust:bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY deploy ./deploy
COPY tests/fixtures ./tests/fixtures

RUN cargo build --release --locked --bin llm-gateway --bin llm-risk-lab

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /src/target/release/llm-gateway /usr/local/bin/llm-gateway
COPY --from=builder /src/target/release/llm-risk-lab /usr/local/bin/llm-risk-lab
COPY .env.example /app/.env.example

RUN mkdir -p /app/data

ENV GATEWAY_BIND=127.0.0.1:8080
ENV DB_PATH=/app/data/gateway.sqlite3

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/llm-gateway"]
CMD ["serve"]
