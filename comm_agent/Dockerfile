FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install Python and system deps
RUN apt update && apt install -y \
    python3 \
    python3-pip \
    python3-venv \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /agent

# Copy entire project (not just agent.py)
COPY . /agent

# Install Python dependencies if requirements.txt exists
RUN if [ -f requirements.txt ]; then \
        pip3 install --no-cache-dir -r requirements.txt; \
    fi

# Make sure run.sh is executable if present
RUN if [ -f run.sh ]; then chmod +x run.sh; fi

# Default start command
CMD ["sh", "-c", "if [ -f run.sh ]; then sh run.sh; else python3 agent.py; fi"]
