#!/bin/bash

# Set PATH for cron compatibility
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

# Restrict permissions on generated reports
umask 077

# Verify root privileges
if [ "$EUID" -ne 0 ]; then
    echo "Please run this script as root."
    exit 2
fi

# Create the report directory and timestamp
REPORT_DIR="/var/log/security-audit"
mkdir -p "$REPORT_DIR" || exit 2
TIMESTAMP=$(date +%Y-%m-%d_%H-%M-%S)
REPORT="$REPORT_DIR/security_$TIMESTAMP.txt"

# Initialize exit status
STATUS=0

# Redirect report output to the timestamped file
exec 3>&1
exec > "$REPORT" 2>&1

echo "Security Audit Report"
echo "Hostname: $(hostname)"
echo "Date: $(date)"

# Check failed SSH logins
echo
echo "=== Failed SSH Logins: Last 24 Hours ==="

SSH_LOG=$(journalctl --since "24 hours ago" -u ssh.service -u sshd.service --no-pager)

if [ "$?" -ne 0 ]; then
    echo "Unable to read SSH logs."
    STATUS=2
else
    FAILED=$(echo "$SSH_LOG" | grep -Ei "Failed password|Failed publickey|authentication failure")

    if [ -n "$FAILED" ]; then
        echo "$FAILED"
        STATUS=1
    else
        echo "No matching failed SSH logins found."
    fi
fi

# List accounts with UID 0
echo
echo "=== UID 0 Accounts ==="
awk -F: '$3 == 0 {print $1}' /etc/passwd

EXTRA_ROOT=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)

if [ -n "$EXTRA_ROOT" ]; then
    echo "WARNING: Additional UID 0 accounts detected."
    STATUS=1
fi

# Check accounts with empty passwords
echo
echo "=== Accounts With Empty Passwords ==="

EMPTY=$(awk -F: '$2 == "" {print $1}' /etc/shadow)

if [ -n "$EMPTY" ]; then
    echo "$EMPTY"
    STATUS=1
else
    echo "No accounts with empty passwords found."
fi

# List listening TCP and UDP ports
echo
echo "=== Listening Ports ==="

if ! ss -tulnp; then
    STATUS=2
fi

# Display final audit status
echo
echo "Audit exit status: $STATUS"
echo "Report saved to: $REPORT" >&3

exit "$STATUS"
