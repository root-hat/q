#!/bin/bash
# ARCH HARDENING SUPER SCRIPT - Fully Automated Smart Version (v9)
# Applies Lynis suggestions, backups, logging, ultra-report, GRUB password management
set -euo pipefail

# -----------------------------
# Trap for safe exit
# -----------------------------
trap 'echo "Script interrupted! Check $LOG_FILE for details."; exit 1' INT TERM

# -----------------------------
# Root check & concurrency
# -----------------------------
[[ $EUID -ne 0 ]] && echo "Please run as root" && exit 1
if pgrep -f "$(basename "$0")" | grep -v "$$"; then
    echo "Another instance is running. Exiting."
    exit 1
fi

# -----------------------------
# Dependencies
# -----------------------------
for cmd in rsync lynis pacman aide iptables systemctl grub-mkpasswd-pbkdf2 openssl; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "$cmd required but missing! Exiting."; exit 1; }
done

# -----------------------------
# Configuration
# -----------------------------
BACKUP_DIR="/var/lib/hardening/backup_$(date +%F_%H%M)"
LOG_FILE="$BACKUP_DIR/hardening.log"
REPORT_FILE="$BACKUP_DIR/report_$(date +%F_%H%M).txt"
LYNIS_LOG="/var/log/lynis.log"
INITIAL_INDEX_FILE="$BACKUP_DIR/initial_index.txt"
GRUB_PASS_FILE="$BACKUP_DIR/grub_password.enc"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

backup_file() { [[ -f "$1" ]] && cp "$1" "$BACKUP_DIR/$(basename "$1").bak" && chmod 600 "$BACKUP_DIR/$(basename "$1").bak"; }
log_action() { echo "$(date '+%F %T') - $1" | tee -a "$LOG_FILE"; }
error_exit() { log_action "ERROR: $1"; exit 1; }

# -----------------------------
# Full system backup
# -----------------------------
backup_full_system() {
    FULL_BACKUP_DIR="$BACKUP_DIR/full_system_$(date +%F_%H%M)"
    mkdir -p "$FULL_BACKUP_DIR"
    log_action "Starting full system backup to $FULL_BACKUP_DIR ..."
    rsync -aAXv --numeric-ids --info=progress2 \
        --exclude={"/dev/*","/proc/*","/sys/*","/tmp/*","/run/*","/mnt/*","/media/*","/lost+found","/snap/*"} \
        / "$FULL_BACKUP_DIR" | tee -a "$LOG_FILE"
    log_action "Full system backup completed."
}

backup_iptables() {
    IPT_FILE="$BACKUP_DIR/iptables_$(date +%F_%H%M).rules"
    iptables-save > "$IPT_FILE" && chmod 600 "$IPT_FILE"
    log_action "iptables rules backed up to $IPT_FILE"
}

# -----------------------------
# Estimate hardening gain
# -----------------------------
estimate_gain() {
    local key="$1"
    case "$key" in
        GRUB) [[ -f /etc/grub.d/40_custom ]] && grep -q "password_pbkdf2" /etc/grub.d/40_custom && echo 0 || echo 5 ;;
        "core dump") grep -q "hard core 0" /etc/security/limits.conf && echo 0 || echo 2 ;;
        password) grep -q "pam_pwquality.so" /etc/pam.d/system-auth && echo 0 || echo 5 ;;
        "system services")
            COUNT=$(systemctl list-units --type=service --state=running --no-legend | awk '{print $1}' | while read -r svc; do
                [[ -f "/etc/systemd/system/$svc.service.d/hardening.conf" ]] || echo 1
            done | wc -l)
            [[ $COUNT -gt 0 ]] && echo 7 || echo 0 ;;
        sysctl)
            SAFE=1
            [[ $(sysctl -n kernel.randomize_va_space 2>/dev/null) -ne 2 ]] && SAFE=0
            [[ $(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null) -ne 1 ]] && SAFE=0
            [[ $(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null) -ne 0 ]] && SAFE=0
            [[ $(sysctl -n net.ipv4.conf.all.send_redirects 2>/dev/null) -ne 0 ]] && SAFE=0
            [[ $SAFE -eq 0 ]] && echo 3 || echo 0 ;;
        iptables) iptables -L INPUT -n 2>/dev/null | grep -q DROP && echo 0 || echo 5 ;;
        "file integrity") [[ -f /var/lib/aide/aide.db ]] && echo 0 || echo 4 ;;
        banner) grep -q "Unauthorized access" /etc/issue && echo 0 || echo 1 ;;
        USB) grep -q "usb-storage" /etc/modprobe.d/hardening.conf && echo 0 || echo 3 ;;
        arch-audit) pacman -Qi arch-audit &>/dev/null && echo 0 || echo 2 ;;
        *) echo 0 ;;
    esac
}

# -----------------------------
# Start script
# -----------------------------
echo "=== ARCH HARDENING SUPER STARTED ==="
log_action "Backup directory: $BACKUP_DIR"
log_action "Log file: $LOG_FILE"

backup_full_system
backup_iptables

[[ ! -f "$LYNIS_LOG" ]] && error_exit "Lynis log missing at $LYNIS_LOG"

CURRENT_INDEX=$(lynis show info 2>/dev/null | grep "Hardening index" | awk '{print $3}')
[[ -z "$CURRENT_INDEX" ]] && error_exit "Cannot retrieve initial Hardening Index"
echo "$CURRENT_INDEX" > "$INITIAL_INDEX_FILE"

SUGGESTIONS=$(grep "Suggestion:" "$LYNIS_LOG" | cut -d: -f2- | sed 's/^\s*//')
log_action "Applying Lynis suggestions..."

for suggestion in $SUGGESTIONS; do
    case "$suggestion" in
        *GRUB*) KEY="GRUB" ;;
        *core\ dump*) KEY="core dump" ;;
        *password*) KEY="password" ;;
        *system\ services*) KEY="system services" ;;
        *sysctl*) KEY="sysctl" ;;
        *iptables*) KEY="iptables" ;;
        *file\ integrity*) KEY="file integrity" ;;
        *banner*) KEY="banner" ;;
        *USB*|*firewire*) KEY="USB" ;;
        *arch-audit*|*package\ audit*) KEY="arch-audit" ;;
        *) KEY="unknown" ;;
    esac

    EST_GAIN=$(estimate_gain "$KEY")
    [[ $EST_GAIN -eq 0 ]] && log_action "Skipping $suggestion (already applied)" && continue
    log_action "Applying $suggestion (estimated gain: +$EST_GAIN%)"

    case "$KEY" in
        GRUB)
            GRUB_CONF="/etc/grub.d/40_custom"
            backup_file "$GRUB_CONF"
            if ! grep -q "password_pbkdf2" "$GRUB_CONF"; then
                GRUB_PLAIN_PASS=$(openssl rand -base64 12)
                GRUB_HASH=$(echo "$GRUB_PLAIN_PASS" | grub-mkpasswd-pbkdf2 2>/dev/null | awk '/PBKDF2/ {print $NF}')
                echo -e "\nset superusers=\"root\"\npassword_pbkdf2 root $GRUB_HASH" >> "$GRUB_CONF"
                update-grub
                read -s -p "Enter encryption key for GRUB password: " ENC_KEY
                echo "$GRUB_PLAIN_PASS" | openssl enc -aes-256-cbc -salt -out "$GRUB_PASS_FILE" -k "$ENC_KEY"
                chmod 600 "$GRUB_PASS_FILE"
                log_action "GRUB password set and stored encrypted."
            fi
            ;;
        core\ dump)
            LIMITS_CONF="/etc/security/limits.conf"
            backup_file "$LIMITS_CONF"
            grep -q "hard core 0" "$LIMITS_CONF" || echo "* hard core 0" >> "$LIMITS_CONF"
            ;;
        password)
            pacman -Sy --noconfirm libpam-pwquality
            backup_file /etc/security/pwquality.conf
            cat > /etc/security/pwquality.conf <<EOF
minlen = 12
ucredit = -1
lcredit = -1
dcredit = -1
ocredit = -1
retry = 3
EOF
            backup_file /etc/login.defs
            sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs
            sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   7/' /etc/login.defs
            sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   14/' /etc/login.defs
            grep -q "^UMASK" /etc/login.defs || echo "UMASK 027" >> /etc/login.defs
            ;;
        sysctl)
            SYSCTL_CONF="/etc/sysctl.d/99-hardening.conf"
            backup_file "$SYSCTL_CONF"
            cat > "$SYSCTL_CONF" <<EOF
kernel.randomize_va_space=2
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.all.send_redirects=0
EOF
            sysctl --system
            ;;
        iptables)
            backup_iptables
            iptables -P INPUT DROP
            iptables -P FORWARD DROP
            iptables -P OUTPUT ACCEPT
            iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
            iptables -A INPUT -i lo -j ACCEPT
            ;;
        file\ integrity)
            pacman -Sy --noconfirm aide
            aide --init
            mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
            ;;
        banner)
            ISSUE_FILE="/etc/issue"
            backup_file "$ISSUE_FILE"
            cat > "$ISSUE_FILE" <<EOF
Unauthorized access is prohibited. All activity may be monitored.
EOF
            ;;
        USB)
            MOD_CONF="/etc/modprobe.d/hardening.conf"
            backup_file "$MOD_CONF"
            cat > "$MOD_CONF" <<EOF
install usb-storage /bin/true
install firewire-core /bin/true
EOF
            ;;
        arch-audit)
            pacman -Sy --noconfirm arch-audit
            ;;
    esac
done

# -----------------------------
# Generate report
# -----------------------------
echo "=== ARCH HARDENING SUPER REPORT ===" > "$REPORT_FILE"
echo "Generated: $(date)" >> "$REPORT_FILE"
echo "Initial Hardening Index: $(cat "$INITIAL_INDEX_FILE")" >> "$REPORT_FILE"
CURRENT_INDEX=$(lynis show info 2>/dev/null | grep "Hardening index" | awk '{print $3}')
echo "Current Hardening Index: $CURRENT_INDEX" >> "$REPORT_FILE"
echo "Report saved to: $REPORT_FILE"
log_action "Script completed. Ultra-report generated."

