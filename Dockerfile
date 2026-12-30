FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    make \
    python3 \
    python3-pip \
    openjdk-21-jdk-headless \
    lsof \
    curl \
    ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace/lockscope
COPY . /workspace/lockscope

RUN make clean all && \
    make test-contract && \
    make test-c && \
    make test-regress

CMD ["make", "test"]
