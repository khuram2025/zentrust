# A disposable Ubuntu 26.04 client with the zentrust-node package installed.
# Used only by lab/acceptance; no systemd, so the lab starts `zt-node up`
# with the same arguments as zentrust-node.service.
FROM ubuntu:26.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping nftables python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY zentrust-node.deb /tmp/zentrust-node.deb
RUN apt-get update && apt-get install -y /tmp/zentrust-node.deb && rm -rf /var/lib/apt/lists/* \
 && zt-node --version
CMD ["sleep", "infinity"]
