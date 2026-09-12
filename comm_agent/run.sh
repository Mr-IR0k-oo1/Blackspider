#!/bin/sh

echo "Starting Command Cleaner..."
python3 agent.py &

echo "Starting Intent Engine..."
python3 file_listener.py &

wait
