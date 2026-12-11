# Build stage
FROM gcc:13 AS build
WORKDIR /src
COPY . .
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j"$(nproc)"

# Runtime stage
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /var/lib/honeypot --shell /usr/sbin/nologin honey

COPY --from=build /src/build/honeypot-cpp /usr/local/bin/honeypot-cpp
COPY config.example.ini /etc/honeypot/config.ini

RUN mkdir -p /var/lib/honeypot && chown -R honey:honey /var/lib/honeypot
VOLUME ["/var/lib/honeypot"]
USER honey
WORKDIR /var/lib/honeypot

# Real service ports inside the container. Map them 1:1 on the host.
EXPOSE 22 80 3306 6379

ENTRYPOINT ["/usr/local/bin/honeypot-cpp", "--config", "/etc/honeypot/config.ini", "--data-dir", "/var/lib/honeypot"]
