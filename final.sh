#!/bin/bash

# Exit on errors
set -e

# Root check
if [[ "$EUID" -ne 0 ]]; then
  echo " Please run as root."
  exit 1
fi

echo " Starting Linux Hardening Script..."

####################################
### 1. Kernel Hardening (sysctl) ###
####################################
#network
echo "=================================="
echo " Kernel Hardening Configuration..."
echo "=================================="
CONF_FILE="/etc/sysctl.d/99-hardening.conf"

declare -A settings=(
  ["net.ipv4.conf.all.log_martians"]="1"
  ["net.ipv4.conf.default.log_martians"]="1"
  ["net.ipv4.icmp_ignore_bogus_error_responses"]="1"
  ["net.ipv4.icmp_echo_ignore_broadcasts"]="1"
  ["net.ipv4.conf.all.send_redirects"]="0"
  ["net.ipv4.conf.default.send_redirects"]="0"
  ["net.ipv4.conf.all.secure_redirects"]="0"
  ["net.ipv4.conf.default.secure_redirects"]="0"
  ["net.ipv4.conf.all.accept_redirects"]="0"
  ["net.ipv4.conf.default.accept_redirects"]="0"
  ["net.ipv4.conf.all.accept_source_route"]="0"
  ["net.ipv4.conf.default.accept_source_route"]="0"
  ["net.ipv4.route.flush"]="1"
)

if [ ! -f "$CONF_FILE" ]; then
  echo "# Sysctl Hardening Settings" > "$CONF_FILE"
fi

for key in "${!settings[@]}"; do
  value="${settings[$key]}"
  if grep -qE "^\s*${key}\s*=" "$CONF_FILE"; then
    echo "✔ $key already set"
  else
    echo "➕ Adding $key = $value"
    echo "$key = $value" >> "$CONF_FILE"
  fi
done

sysctl --system > /dev/null
echo " Kernel settings applied."

##########################################
### 2. Mount Options Hardening   ###
##########################################

echo "============================="
echo " Mount Options Hardening..."
echo "============================="
NOSUID_MOUNT_POINTS=("/tmp" "/var" "/var/tmp" "/var/log" "/home")
NOEXEC_MOUNT_POINTS=("/tmp" "/var/tmp" "/var/log")
NODEV_MOUNT_POINTS=("/tmp" "/var" "/var/tmp" "/var/log" "/home")

check_option() {
  local option="$1"
  shift
  local mount_points=("$@")

  echo ""
  echo "🔎 Checking for '$option' on: ${mount_points[*]}"

  for mp in "${mount_points[@]}"; do
    if mountpoint -q "$mp"; then
      echo -n "Checking $mp: "
      current_opts=$(findmnt -no OPTIONS "$mp")

      if [[ "$current_opts" != *"$option"* ]]; then
        echo " missing"
        echo "   Remounting $mp with $option..."
        if mount -o remount,"$option" "$mp"; then
          echo "   Remounted $mp with $option"
        else
          echo "   Failed to remount $mp with $option"
        fi

        echo "   Ensuring persistence in /etc/fstab..."
        cp /etc/fstab /etc/fstab.bak

        mp_escaped=$(echo "$mp" | sed 's/\//\\\//g')
        if grep -qE "^[^#].*\s$mp\s" /etc/fstab; then
          sed -i "/^[^#].*\s$mp_escaped\s/ s/\(defaults\|[^ ]*\)/&,${option}/" /etc/fstab
          echo "   Updated existing /etc/fstab entry for $mp"
        else
          echo "# WARNING: Added generic entry for $mp with $option - customize device/fs type!" >> /etc/fstab
          echo "tmpfs $mp tmpfs defaults,$option 0 0" >> /etc/fstab
          echo "  ⚠ Added generic entry for $mp - verify manually!"
        fi
      else
        echo " present"
      fi
    else
      echo "⚠ $mp does not exist or is not mounted."
    fi
  done
}

check_option "nosuid" "${NOSUID_MOUNT_POINTS[@]}"
check_option "noexec" "${NOEXEC_MOUNT_POINTS[@]}"
check_option "nodev"  "${NODEV_MOUNT_POINTS[@]}"

echo " Mount option checks completed."
echo " "
echo "=============================="
echo " UFW Firewall Configuration..."
echo "=============================="
if ! command -v ufw >/dev/null 2>&1; then
  echo " Installing ufw..."
  apt update -qq
  apt install -y ufw
else
  echo "✔ UFW is already installed."
fi

if dpkg-query -W -f='${Status}' iptables-persistent 2>/dev/null | grep -q "installed"; then
  echo " Removing iptables-persistent to avoid conflict..."
  apt remove -y iptables-persistent
else
  echo " iptables-persistent is not installed."
fi

echo "Enabling UFW..."
ufw --force enable
systemctl enable ufw
systemctl start ufw

# Allow loopback
ufw allow in on lo > /dev/null 2>&1 || true
ufw allow out on lo > /dev/null 2>&1 || true
ufw deny in from 127.0.0.0/8 to any > /dev/null 2>&1 || true

echo " Loopback rules configured."

echo ""
echo "Final UFW Status:"
ufw status verbose

########################################
# 4. AppArmor Setup and Enforcement
########################################

echo ""
echo "======================================"
echo "APPARMOR CONFIGURATION"
echo "======================================"

required_pkgs=("apparmor" "apparmor-utils")

echo "Checking for AppArmor packages..."
for pkg in "${required_pkgs[@]}"; do
  if ! dpkg -s "$pkg" &>/dev/null; then
    echo "Installing $pkg..."
    apt-get update -qq
    apt-get install -y "$pkg"
  else
    echo "$pkg is already installed."
  fi
done

GRUB_FILE="/etc/default/grub"
if ! grep -q 'apparmor=1' "$GRUB_FILE"; then
  echo "Adding AppArmor boot parameters to GRUB..."
  sed -i 's/GRUB_CMDLINE_LINUX="/GRUB_CMDLINE_LINUX="apparmor=1 security=apparmor /' "$GRUB_FILE"
  update-grub
else
  echo "GRUB already configured for AppArmor."
fi

essential_patterns=(
  "firefox" "apt" "dpkg" "gdm" "snapd" "sshd"
  "NetworkManager" "udisks" "systemd" "chrome"
  "vivaldi" "lightdm"
)

echo "Applying AppArmor profiles..."
for profile in /etc/apparmor.d/*; do
  profile_name=$(basename "$profile")
  skip_enforce=false
  for pattern in "${essential_patterns[@]}"; do
    if [[ "$profile_name" == *"$pattern"* ]]; then
      skip_enforce=true
      break
    fi
  done

  if $skip_enforce; then
    echo "Setting $profile_name to complain mode"
    aa-complain "$profile" 2>/dev/null || echo "Failed to apply complain mode to $profile"
  else
    echo "Enforcing $profile_name"
    aa-enforce "$profile" 2>/dev/null || echo "Failed to enforce $profile"
  fi
done

echo "Reloading AppArmor..."
systemctl restart apparmor

echo "AppArmor status summary:"
apparmor_status | grep -E "profiles are|mode"

echo ""
echo "======================================"
echo "HARDENING ACCESS TO PASSWD AND SHADOW FILES"
echo "======================================"

# Secure /etc/passwd
echo "Setting permissions for /etc/passwd..."
chmod 644 /etc/passwd
chown root:root /etc/passwd
echo "/etc/passwd permissions set to 644 (owner: root:root)"

# Secure /etc/shadow
echo "Setting permissions for /etc/shadow..."
chmod 640 /etc/shadow
chown root:shadow /etc/shadow
echo "/etc/shadow permissions set to 000 (owner: root:shadow)"


echo ""
echo "======================================"
echo "CONFIGURING PAM FOR STRONG PASSWORDS"
echo "======================================"

# Install pwquality if not present
if ! dpkg -s libpam-pwquality &>/dev/null; then
  echo "Installing libpam-pwquality..."
  apt update -qq
  apt install -y libpam-pwquality
else
  echo "libpam-pwquality is already installed."
fi

# Configure /etc/pam.d/common-password
PAM_FILE="/etc/pam.d/common-password"
if ! grep -q "pam_pwquality.so" "$PAM_FILE"; then
  echo "Adding pam_pwquality to $PAM_FILE..."
  sed -i '/pam_unix.so/ i password requisite pam_pwquality.so retry=3' "$PAM_FILE"
else
  echo "pam_pwquality is already configured in $PAM_FILE."
fi

# Configure /etc/security/pwquality.conf
PWCONF="/etc/security/pwquality.conf"
echo "Configuring $PWCONF..."

declare -A pw_settings=(
  [minlen]=12
  [dcredit]=-1
  [ucredit]=-1
  [lcredit]=-1
  [ocredit]=-1
  [retry]=3
  [enforce_for_root]=1
)

# Apply each setting
for key in "${!pw_settings[@]}"; do
  val="${pw_settings[$key]}"
  if grep -q "^$key" "$PWCONF"; then
    sed -i "s/^$key.*/$key = $val/" "$PWCONF"
  else
    echo "$key = $val" >> "$PWCONF"
  fi
done

echo "PAM password policy hardened successfully."


echo ""
echo "=================="
echo " MALWARE SCAN JOB"
echo "=================="

# Get absolute path of the scanning script (update this if different)
SCAN_SCRIPT="/home/kali/Desktop/Stage/finished/scan.sh"
CRON_TIME="0 19 * * *"
CRON_JOB="$CRON_TIME bash $SCAN_SCRIPT # daily malware/rootkit scan"

echo "🕒 Setting up cron job to run scan daily at 19:00..."

# Check if the cron job already exists
if crontab -l 2>/dev/null | grep -Fq "$SCAN_SCRIPT"; then
    echo "✔ Cron job already exists. No changes made."
else
    (crontab -l 2>/dev/null; echo "$CRON_JOB") | crontab -
    echo "✅ Cron job added:"
    echo "$CRON_JOB"
fi

echo ""
echo "==================="
echo " CONFIGURING BACKUP"
echo "==================="

# Step 1: Install rclone if not installed
if ! command -v rclone &> /dev/null; then
    echo "[*] Installing rclone..."
    sudo apt update && sudo apt install -y rclone
else
    echo "[+] rclone already installed."
fi

# Step 2: Create rclone config if not present
RCLONE_CONFIG="$HOME/.config/rclone/rclone.conf"

if [ ! -f "$RCLONE_CONFIG" ]; then
    echo "[*] No rclone config found. Launching configuration..."
    echo "[!] Please follow the interactive steps to link your cloud drive."
    rclone config
else
    echo "[+] Existing rclone configuration found at $RCLONE_CONFIG"
fi

# Step 3: Create cron job for backup.sh at 2 AM daily
BACKUP_SCRIPT_PATH="/home/kali/Desktop/final/backup.sh"

if [ ! -f "$BACKUP_SCRIPT_PATH" ]; then
    echo "❌ Error: $BACKUP_SCRIPT_PATH not found. Please place your backup.sh script in your home directory."
    exit 1
fi

# Ensure the script is executable
chmod +x "$BACKUP_SCRIPT_PATH"

#Create cron job
CRON_JOB="0 19 * * * $BACKUP_SCRIPT_PATH"

# Check if it's already in the crontab
(crontab -l 2>/dev/null | grep -F "$BACKUP_SCRIPT_PATH") && {
    echo "[+] Cron job for backup.sh already exists."
} || {
    (crontab -l 2>/dev/null; echo "$CRON_JOB") | crontab -
    echo "[+] Cron job added: $CRON_JOB"
}

echo " Backup configuration completed successfully."


echo "🔍 Checking if 'aide' and 'aide-common' are installed..."

# Install missing packages
for apkg in aide aide-common; do
    if ! dpkg -s "$apkg" >/dev/null 2>&1; then
        echo "📦 Installing $apkg..."
        apt-get update
        apt-get install -y "$apkg"
    else
        echo "✅ $apkg is already installed."
    fi
done

# Initialize the AIDE database
echo "📦 Running aideinit to create baseline database..."
aideinit

# Move the new database to the correct location
echo "📂 Moving database to /var/lib/aide/aide.db..."
mv -f /var/lib/aide/aide.db.new /var/lib/aide/aide.db

# Check for cron job related to aide
echo "🔍 Checking for cron job related to AIDE..."

CRON_CMD="/usr/bin/aide.wrapper --config /etc/aide/aide.conf --check"
CRON_LINE="0 19 * * * $CRON_CMD"

# Check root's crontab for the command
if crontab -l 2>/dev/null | grep -F "$CRON_CMD" >/dev/null; then
    echo "✅ Cron job already exists."
else
    echo "➕ Adding AIDE cron job to run daily at 5:00 AM..."
    (crontab -l 2>/dev/null; echo "$CRON_LINE") | crontab -
    echo "✅ Cron job added."
fi


##############################
### 4. Done                ###
##############################

echo ""
echo " Hardening script completed successfully."
