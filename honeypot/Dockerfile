FROM ubuntu:22.04

RUN apt update && apt install -y \
    openssh-server \
    strace \
    sudo \
    iputils-ping \
    net-tools \
    curl \
    wget \
    nmap \
    netcat-traditional \
    dnsutils \
    vim \
    nano \
    less \
    procps \
    lsof \
    tcpdump \
    iproute2 \
    build-essential \
    python3 \
    git \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir /var/run/sshd

# Create attacker user
RUN useradd -m attacker && echo "attacker:password123" | chpasswd

# Create log directory
RUN mkdir -p /honeypot/logs && \
    chown attacker:attacker /honeypot/logs

# Copy fake shell
COPY fake_shell.sh /home/attacker/fake_shell.sh
RUN chmod +x /home/attacker/fake_shell.sh
RUN chown attacker:attacker /home/attacker/fake_shell.sh

RUN usermod -s /home/attacker/fake_shell.sh attacker

EXPOSE 22

CMD ["/usr/sbin/sshd", "-D"]
