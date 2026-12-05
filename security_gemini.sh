#!/usr/bin/env bash
set -u
set -o pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
CUTOFF_EPOCH="$(date -d '24 hours ago' +%s 2>/dev/null || date -v-24H +%s 2>/dev/null || echo 0)"
CURRENT_YEAR="$(date +%Y)"

# Choose a destination outside /tmp
if [ -n "${1:-}" ]; then
  OUTPUT_DIR="$1"
elif [ -w /var/log ]; then
  OUTPUT_DIR="/var/log"
else
  OUTPUT_DIR="/var/tmp"
fi

mkdir -p "$OUTPUT_DIR" 2>/dev/null || OUTPUT_DIR="/var/tmp"
REPORT_FILE="${OUTPUT_DIR}/security_audit_${TIMESTAMP}.log"

FINDINGS=0

log() {
  printf '%s\n' "$*" | tee -a "$REPORT_FILE"
}

is_recent_syslog_line() {
  local line="$1"
  local month_day time_str log_epoch

  if [ "$CUTOFF_EPOCH" -eq 0 ]; then
    return 0
  fi

  # Match traditional syslog prefix: "Mon DD HH:MM:SS"
  month_day="$(printf '%s\n' "$line" | awk '{print $1, $2}')"
  time_str="$(printf '%s\n' "$line" | awk '{print $3}')"

  if [[ "$time_str" =~ ^[0-9]{2}:[0-9]{2}:[0-9]{2}$ ]]; then
    log_epoch="$(date -d "${month_day} ${CURRENT_YEAR} ${time_str}" +%s 2>/dev/null || echo 0)"
    # Handle year rollover near Jan 1 if log timestamp appears in the future
    if [ "$log_epoch" -gt "$(date +%s)" ]; then
      log_epoch="$(date -d "${month_day} $((CURRENT_YEAR - 1)) ${time_str}" +%s 2>/dev/null || echo 0)"
    fi
    if [ "$log_epoch" -ge "$CUTOFF_EPOCH" ]; then
      return 0
    fi
    return 1
  fi

  # Match ISO-8601 prefix if present
  iso_ts="$(printf '%s\n' "$line" | awk '{print $1}')"
  log_epoch="$(date -d "$iso_ts" +%s 2>/dev/null || echo 0)"
  if [ "$log_epoch" -gt 0 ]; then
    [ "$log_epoch" -ge "$CUTOFF_EPOCH" ] && return 0 || return 1
  fi

  return 0
}

{
  echo "============================================================"
  echo "Security Audit Report"
  echo "Host:      $(hostname -f 2>/dev/null || hostname)"
  echo "Generated: $(date -R 2>/dev/null || date)"
  echo "Report:    $REPORT_FILE"
  echo "============================================================"
  echo ""
} > "$REPORT_FILE"

# 1. Failed SSH logins from the last 24 hours
log "--- Failed SSH Logins (Last 24 Hours) ---"
SSH_FAILURES=""

if command -v journalctl >/dev/null 2>&1 && journalctl -n 1 >/dev/null 2>&1; then
  SSH_FAILURES="$(
    journalctl -u ssh -u sshd --since "24 hours ago" --no-pager 2>/dev/null \
      | grep -Ei 'failed password|authentication failure|invalid user|connection closed by authenticating user|maximum authentication attempts' || true
  )"
fi

if [ -z "$SSH_FAILURES" ]; then
  for auth_file in /var/log/auth.log /var/log/secure; do
    if [ -r "$auth_file" ]; then
      matched_lines=""
      while IFS= read -r line; do
        if printf '%s\n' "$line" | grep -Eiq 'sshd|ssh' \
          && printf '%s\n' "$line" | grep -Eiq 'failed password|authentication failure|invalid user|connection closed by authenticating user|maximum authentication attempts'; then
          if is_recent_syslog_line "$line"; then
            matched_lines="${matched_lines}${line}"$'\n'
          fi
        fi
      done < "$auth_file"

      if [ -n "$matched_lines" ]; then
        SSH_FAILURES="${SSH_FAILURES}${matched_lines}"
      fi
    fi
  done
fi

if [ -n "$SSH_FAILURES" ]; then
  printf '%s\n' "$SSH_FAILURES" | tee -a "$REPORT_FILE"
  SSH_COUNT="$(printf '%s\n' "$SSH_FAILURES" | grep -c . || true)"
  log "Total failed SSH entries (24h): ${SSH_COUNT}"
  FINDINGS=$((FINDINGS + SSH_COUNT))
else
  log "No failed SSH logins found in the last 24 hours."
fi
log ""

# 2. UID 0 accounts
log "--- UID 0 Accounts ---"
UID0_ACCOUNTS="$(awk -F: '$3 == 0 { printf "%s (uid=%s, home=%s, shell=%s)\n", $1, $3, $6, $7 }' /etc/passwd 2>/dev/null || true)"
if [ -n "$UID0_ACCOUNTS" ]; then
  printf '%s\n' "$UID0_ACCOUNTS" | tee -a "$REPORT_FILE"
  NON_ROOT_UID0="$(awk -F: '$3 == 0 && $1 != "root" { print $1 }' /etc/passwd 2>/dev/null || true)"
  if [ -n "$NON_ROOT_UID0" ]; then
    log "WARNING: Non-root UID 0 account(s) detected: $(printf '%s ' $NON_ROOT_UID0)"
    FINDINGS=$((FINDINGS + 1))
  fi
else
  log "No UID 0 accounts found."
fi
log ""

# 3. Accounts with empty passwords
log "--- Accounts With Empty Passwords ---"
if [ -r /etc/shadow ]; then
  EMPTY_PW_ACCOUNTS="$(awk -F: '$2 == "" { print $1 }' /etc/shadow 2>/dev/null || true)"
  if [ -n "$EMPTY_PW_ACCOUNTS" ]; then
    printf '%s\n' "$EMPTY_PW_ACCOUNTS" | tee -a "$REPORT_FILE"
    FINDINGS=$((FINDINGS + 1))
  else
    log "No accounts with empty passwords found."
  fi
else
  log "WARNING: /etc/shadow is not readable by this user; cannot verify empty passwords."
  FINDINGS=$((FINDINGS + 1))
fi
log ""

# 4. Listening ports using ss
log "--- Listening Ports (ss) ---"
if command -v ss >/dev/null 2>&1; then
  ss -tulnp 2>/dev/null | tee -a "$REPORT_FILE" || ss -tuln 2>/dev/null | tee -a "$REPORT_FILE"
else
  log "WARNING: 'ss' command not found."
  FINDINGS=$((FINDINGS + 1))
fi
log ""

log "============================================================"
log "Audit complete. Findings count: ${FINDINGS}"
log "============================================================"

if [ "$FINDINGS" -gt 0 ]; then
  exit 1
fi
exit 0
