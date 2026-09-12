#!/bin/bash

LOGDIR="/honeypot/logs"
CMDLOG="$LOGDIR/commands.log"
SYSLOG="$LOGDIR/syscalls.log"

echo "=== Session Started: $(date) ===" >> $CMDLOG
echo "Source: $SSH_CONNECTION" >> $CMDLOG
echo "--------------------------------" >> $CMDLOG

while true; do
    echo -n "root@server:~# "
    read cmd

    echo "$(date) | $SSH_CONNECTION | $cmd" >> $CMDLOG

    # Trace system calls safely
    strace -f -o /tmp/trace.log bash -c "$cmd" 2>/dev/null

    cat /tmp/trace.log >> $SYSLOG
    rm /tmp/trace.log

    bash -c "$cmd"
done
