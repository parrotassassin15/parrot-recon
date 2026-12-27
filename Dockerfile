# Multi-stage Dockerfile for Parrot Recon
FROM golang:1.23-bookworm AS go-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    && go install -v github.com/lukasikic/subzy@latest \
    && go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
    && go install -v github.com/projectdiscovery/katana/cmd/katana@latest

FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        dnsutils \
        ffuf \
        libpcap0.8 \
        lynx \
        nikto \
        nmap \
        python3 \
        python3-pip \
        sslyze \
        wafw00f \
    && rm -rf /var/lib/apt/lists/*

COPY --from=go-builder /go/bin/* /usr/local/bin/

COPY . /opt/parrot-recon
WORKDIR /opt/parrot-recon

RUN chmod +x /opt/parrot-recon/parrot-recon.sh /opt/parrot-recon/tools/*.sh

ENTRYPOINT ["/opt/parrot-recon/parrot-recon.sh"]
