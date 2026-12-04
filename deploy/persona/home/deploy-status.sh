#!/bin/sh
echo "Release target:"
ls -ld /var/www/northstar-web/current 2>/dev/null
echo "Recent worker status:"
tail -n 3 /var/log/northstar/worker.log 2>/dev/null
