#!/usr/bin/bash

# ─────────────────────────────────────────────
# Color definitions for output formatting
# ─────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

# ─────────────────────────────────────────────
# Report tracking: arrays to collect pass/fail
# results across all audit sections
# ─────────────────────────────────────────────
PASS_RESULTS=()
FAIL_RESULTS=()

# log_result: records a single check outcome
#   $1 = "PASS" or "FAIL"
#   $2 = check ID (e.g. SSH-01)
#   $3 = short description
#   $4 = detail / current state
#   $5 = fix advice (empty string if PASS)
log_result() {
  local status="$1"
  local id="$2"
  local desc="$3"
  local detail="$4"
  local fix="$5"

  if [[ "$status" == "PASS" ]]; then
    echo -e "  ${GREEN}[PASS]${RESET} ${id} - ${desc}"
    PASS_RESULTS+=("${id}: ${desc}")
  else
    echo -e "  ${RED}[FAIL]${RESET} ${id} - ${desc}"
    echo -e "         ${YELLOW}Detail:${RESET} ${detail}"
    [[ -n "$fix" ]] && echo -e "         ${CYAN}Fix:${RESET}    ${fix}"
    FAIL_RESULTS+=("${id}: ${desc} | Fix: ${fix}")
  fi
}

# ─────────────────────────────────────────────
# Banner printed at script start
# ─────────────────────────────────────────────
print_banner() {
  echo -e "${CYAN}${BOLD}"
  echo '   ____ ___ ____    _   _   _ ____ ___ _____'
  echo '  / ___|_ _/ ___|  / \ | | | |  _ \_ _|_   _|'
  echo ' | |    | |\___ \ / _ \| | | | | | | |  | |'
  echo ' | |___ | | ___) / ___ \ |_| | |_| | |  | |'
  echo '  \____|___|____/_/   \_\___/|____/___| |_|'
  echo -e "${YELLOW}           Linux Security Audit Tool — v1.0${RESET}"
  echo ""
  echo -e "  ${YELLOW}Started:${RESET} $(date '+%Y-%m-%d %H:%M:%S')"
  echo -e "  ${YELLOW}Host:${RESET}    $(hostname)"
  echo -e "  ${YELLOW}User:${RESET}    $(whoami)"
  echo ""
}

# ─────────────────────────────────────────────
# Section header helper for visual separation
# ─────────────────────────────────────────────
section_header() {
  echo ""
  echo -e "${BOLD}── $1 ──${RESET}"
}

# ensure script is run with sudo
if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Error: this script must be run with sudo${RESET}"
  exit 1
fi

# ─────────────────────────────────────────────
# SSH audit
# ─────────────────────────────────────────────
audit_ssh() {
  section_header "SSH Configuration"

  local sshd_binary
  sshd_binary=$(command -v sshd)

  if [[ -z "$sshd_binary" ]]; then
    echo -e "  ${YELLOW}[SKIP]${RESET} SSH is not installed, skipping SSH checks"
    return
  fi

  # helper: query a single sshd config parameter using sshd -T
  get_sshd_param() {
    local param="$1"
    sshd -T 2>/dev/null | grep -i "^${param} " | awk '{print $2}'
  }

  # permit root login
  local root_login
  root_login=$(get_sshd_param "permitrootlogin")
  if [[ "$root_login" == "no" || "$root_login" == "prohibit-password" ]]; then
    log_result "PASS" "SSH-01" "PermitRootLogin is disabled" \
      "Value: ${root_login}" ""
  else
    log_result "FAIL" "SSH-01" "PermitRootLogin is enabled" \
      "Current value: '${root_login}'" \
      "Set 'PermitRootLogin no' in /etc/ssh/sshd_config, then run: systemctl restart sshd"
  fi

  # password authentication
  local pass_auth
  pass_auth=$(get_sshd_param "passwordauthentication")
  if [[ "$pass_auth" == "no" ]]; then
    log_result "PASS" "SSH-02" "PasswordAuthentication is disabled" \
      "Value: ${pass_auth}" ""
  else
    log_result "FAIL" "SSH-02" "PasswordAuthentication is enabled" \
      "Current value: '${pass_auth}'" \
      "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config to enforce SSH key pairs"
  fi

  # max authentication tries
  local max_auth_tries
  max_auth_tries=$(get_sshd_param "maxauthtries")
  if [[ -n "$max_auth_tries" && "$max_auth_tries" -le 4 ]]; then
    log_result "PASS" "SSH-03" "MaxAuthTries is within safe limit" \
      "Value: ${max_auth_tries}" ""
  else
    log_result "FAIL" "SSH-03" "MaxAuthTries is too high or unset" \
      "Current value: '${max_auth_tries:-not set}'" \
      "Set 'MaxAuthTries 3' in /etc/ssh/sshd_config to limit brute-force attempts"
  fi

  # x11 forwarding
  local x11_forward
  x11_forward=$(get_sshd_param "x11forwarding")
  if [[ "$x11_forward" == "no" ]]; then
    log_result "PASS" "SSH-04" "X11Forwarding is disabled" \
      "Value: ${x11_forward}" ""
  else
    log_result "FAIL" "SSH-04" "X11Forwarding is enabled" \
      "Current value: '${x11_forward}'" \
      "Set 'X11Forwarding no' in /etc/ssh/sshd_config to reduce attack surface"
  fi
}

# ─────────────────────────────────────────────
# Firewall audit
# ─────────────────────────────────────────────
audit_firewall() {
  section_header "Firewall"

  local fw_active=false
  local fw_details=""

  # Check UFW
  if command -v ufw &>/dev/null && ufw status | grep -qw "active"; then
    fw_active=true
    fw_details="UFW is active"
  # Check Firewalld
  elif command -v firewall-cmd &>/dev/null && firewall-cmd --state 2>/dev/null | grep -qw "running"; then
    fw_active=true
    fw_details="Firewalld is active"
  # Check nftables
  elif command -v nft &>/dev/null && systemctl is-active --quiet nftables; then
    fw_active=true
    fw_details="nftables service is active"
  # Check raw iptables rules
  elif command -v iptables &>/dev/null && [[ $(iptables -L -n -v 2>/dev/null | wc -l) -gt 8 ]]; then
    fw_active=true
    fw_details="iptables rules detected"
  fi

  if [[ "$fw_active" == true ]]; then
    log_result "PASS" "FW-01" "Firewall is active" "$fw_details" ""
  else
    log_result "FAIL" "FW-01" "No active firewall detected" \
      "None of: ufw, firewalld, nftables, iptables appear active" \
      "Enable a firewall, e.g.: ufw enable  OR  systemctl enable --now firewalld"
  fi
}

# ─────────────────────────────────────────────
# Syslog / auditd audit
# ─────────────────────────────────────────────
audit_syslog() {
  section_header "Logging Daemons"

  # verify active logging daemon
  local log_service_active=false
  local active_daemon=""

  for daemon in systemd-journald rsyslog syslog-ng; do
    if systemctl is-active --quiet "$daemon"; then
      log_service_active=true
      active_daemon="$daemon"
      break
    fi
  done

  if [[ "$log_service_active" == true ]]; then
    log_result "PASS" "LOG-01" "System logging daemon is running" \
      "Active daemon: ${active_daemon}" ""
  else
    log_result "FAIL" "LOG-01" "No system logging daemon is running" \
      "Checked: systemd-journald, rsyslog, syslog-ng" \
      "Install and enable a logging daemon, e.g.: apt install rsyslog && systemctl enable --now rsyslog"
  fi

  # auditd daemon check
  if systemctl is-active --quiet auditd; then
    log_result "PASS" "LOG-02" "auditd is running" \
      "auditd is active" ""
  else
    log_result "FAIL" "LOG-02" "auditd is not running" \
      "auditd is inactive or not installed" \
      "Install and enable auditd: apt install auditd && systemctl enable --now auditd"
  fi
}

# ─────────────────────────────────────────────
# File and credential permissions audit
# ─────────────────────────────────────────────
audit_file_permissions() {
  section_header "File Permissions"

  # helper: check a file's permissions and ownership against expected values
  # uses bitwise check: extra bits set beyond max_perm are flagged
  check_perm() {
    local file="$1"
    local max_perm="$2"
    local check_id="$3"
    local target_owner="$4"
    local target_group="$5"

    if [[ ! -e "$file" ]]; then
      echo -e "  ${YELLOW}[SKIP]${RESET} ${check_id} - ${file} does not exist"
      return
    fi

    local actual_perm
    actual_perm=$(stat -c "%a" "$file")
    local actual_owner
    actual_owner=$(stat -c "%U" "$file")
    local actual_group
    actual_group=$(stat -c "%G" "$file")

    # bitwise verification: actual_perm & ~max_perm must equal 0
    local actual_dec=$((8#$actual_perm))
    local max_dec=$((8#$max_perm))
    local extra_bits=$((actual_dec & ~max_dec))

    local perm_ok=true
    local owner_ok=true

    [[ $extra_bits -ne 0 ]] && perm_ok=false
    [[ "$actual_owner" != "$target_owner" ]] && owner_ok=false
    if [[ -n "$target_group" && "$actual_group" != "$target_group" && "$actual_group" != "root" ]]; then
      owner_ok=false
    fi

    if [[ "$perm_ok" == true && "$owner_ok" == true ]]; then
      log_result "PASS" "$check_id" "Permissions on $file are correct" \
        "Mode: 0${actual_perm}, Owner: ${actual_owner}:${actual_group}" ""
    else
      log_result "FAIL" "$check_id" "Insecure permissions on $file" \
        "Mode: 0${actual_perm} (max allowed: 0${max_perm}), Owner: ${actual_owner}:${actual_group}" \
        "chmod 0${max_perm} ${file} && chown ${target_owner}:${target_group:-root} ${file}"
    fi
  }

  check_perm "/etc/passwd" "644" "FILE-01" "root" "root"
  check_perm "/etc/shadow" "640" "FILE-02" "root" "shadow"
  check_perm "/etc/group" "644" "FILE-03" "root" "root"
}

# ─────────────────────────────────────────────
# User and account management audit
# ─────────────────────────────────────────────
audit_user() {
  section_header "User & Account Management"

  # check for accounts with truly empty passwords (not locked)
  local true_empty_users
  true_empty_users=$(awk -F: '($2 == "") {print $1}' /etc/shadow 2>/dev/null)

  if [[ -z "$true_empty_users" ]]; then
    log_result "PASS" "USR-01" "No accounts with empty passwords found" \
      "All accounts have a password or are locked" ""
  else
    log_result "FAIL" "USR-01" "Accounts with empty passwords detected" \
      "Users: ${true_empty_users}" \
      "Set passwords with: passwd <username>  OR lock accounts: passwd -l <username>"
  fi

  # check for non-root accounts with UID 0
  local uid_zero_users
  uid_zero_users=$(awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd)
  if [[ -z "$uid_zero_users" ]]; then
    log_result "PASS" "USR-02" "No non-root accounts have UID 0" \
      "Only root has UID 0" ""
  else
    log_result "FAIL" "USR-02" "Non-root accounts with UID 0 detected" \
      "Users: ${uid_zero_users}" \
      "Investigate and reassign UIDs: usermod -u <new_uid> <username>"
  fi

  # check system accounts that have a login shell (should use nologin/false)
  local bad_system_shells
  bad_system_shells=$(awk -F: '($3 < 1000 && $1 != "root" && $1 != "sync" && $1 != "shutdown" && $1 != "halt") {
    if ($7 != "/usr/sbin/nologin" && $7 != "/usr/bin/nologin" && $7 != "/bin/false" && $7 != "/sbin/nologin" && $7 != "") print $1 ":" $7
  }' /etc/passwd)

  if [[ -z "$bad_system_shells" ]]; then
    log_result "PASS" "USR-03" "All system accounts use non-login shells" \
      "No unexpected login shells on system accounts" ""
  else
    log_result "FAIL" "USR-03" "System accounts with login shells detected" \
      "Accounts: ${bad_system_shells}" \
      "Disable login for system accounts: usermod -s /usr/sbin/nologin <username>"
  fi
}

# ─────────────────────────────────────────────
# Dangerous legacy services audit
# ─────────────────────────────────────────────
audit_services() {
  section_header "Dangerous Services"

  local dangerous_services=(
    "telnet"
    "rsh"
    "rlogin"
    "rexec"
    "nis"
    "ypbind"
    "tftp"
    "vsftpd"
    "xinetd"
  )

  local found_services=()
  for service in "${dangerous_services[@]}"; do
    if systemctl is-active --quiet "$service"; then
      found_services+=("${service} (active)")
    elif systemctl is-enabled --quiet "$service" 2>/dev/null; then
      found_services+=("${service} (enabled)")
    fi
  done

  if [[ ${#found_services[@]} -eq 0 ]]; then
    log_result "PASS" "SVC-01" "No dangerous legacy services found active or enabled" \
      "Checked: ${dangerous_services[*]}" ""
  else
    # join found services into a single string for display
    local found_str
    found_str=$(printf '%s, ' "${found_services[@]}")
    found_str="${found_str%, }"
    log_result "FAIL" "SVC-01" "Dangerous legacy services are active or enabled" \
      "Found: ${found_str}" \
      "Disable and stop them: systemctl disable --now <service>"
  fi
}

# ─────────────────────────────────────────────
# Final report: print summary and score
# ─────────────────────────────────────────────
print_report() {
  local total=$((${#PASS_RESULTS[@]} + ${#FAIL_RESULTS[@]}))
  local passed=${#PASS_RESULTS[@]}
  local failed=${#FAIL_RESULTS[@]}
  local score=0
  [[ $total -gt 0 ]] && score=$(((passed * 100) / total))

  echo ""
  echo -e "${BOLD}${CYAN}══════════════════════════════════════════════${RESET}"
  echo -e "${BOLD}                  AUDIT REPORT                 ${RESET}"
  echo -e "${BOLD}${CYAN}══════════════════════════════════════════════${RESET}"
  echo ""

  # score display with color based on result
  if [[ $score -ge 80 ]]; then
    echo -e "  ${BOLD}Score: ${GREEN}${score}% (${passed}/${total} checks passed)${RESET}"
  elif [[ $score -ge 50 ]]; then
    echo -e "  ${BOLD}Score: ${YELLOW}${score}% (${passed}/${total} checks passed)${RESET}"
  else
    echo -e "  ${BOLD}Score: ${RED}${score}% (${passed}/${total} checks passed)${RESET}"
  fi

  # list passed checks
  if [[ ${#PASS_RESULTS[@]} -gt 0 ]]; then
    echo ""
    echo -e "  ${GREEN}${BOLD}Passed Checks:${RESET}"
    for item in "${PASS_RESULTS[@]}"; do
      echo -e "    ${GREEN}✔${RESET}  ${item}"
    done
  fi

  # list failed checks with what needs to be improved
  if [[ ${#FAIL_RESULTS[@]} -gt 0 ]]; then
    echo ""
    echo -e "  ${RED}${BOLD}Areas to Improve:${RESET}"
    for item in "${FAIL_RESULTS[@]}"; do
      # split on " | Fix: " to print the check and fix on separate lines
      local check_part="${item%% | Fix:*}"
      local fix_part="${item##* | Fix: }"
      echo -e "    ${RED}✘${RESET}  ${check_part}"
      [[ "$fix_part" != "$item" && -n "$fix_part" ]] &&
        echo -e "       ${CYAN}→${RESET} ${fix_part}"
    done
  fi

  echo ""
  echo -e "${BOLD}${CYAN}══════════════════════════════════════════════${RESET}"
  echo -e "  Completed: $(date '+%Y-%m-%d %H:%M:%S')"
  echo -e "${BOLD}${CYAN}══════════════════════════════════════════════${RESET}"
  echo ""
}

# ─────────────────────────────────────────────
# Main: run all audit sections then print report
# ─────────────────────────────────────────────
print_banner
sleep 2
audit_ssh
sleep 2
audit_firewall
sleep 2
audit_syslog
sleep 2
audit_file_permissions
sleep 2
audit_user
sleep 2
audit_services
sleep 2
print_report
