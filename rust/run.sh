#!/bin/sh

echo "Starting Command Cleaner..."
cleaner &

echo "Starting Intent Engine..."
intent-listener &

wait
