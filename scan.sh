#!/bin/bash

set -e

# === CONFIGURATION ===
SCAN_DIR="/"                            # Scan entire system
QUARANTINE_DIR="/quarantine"
CLAMAV_LOG="/var/log/clamav/quarantine.log"
EXCLUDES="--exclude-dir=^/sys --exclude-dir=^/proc --exclude-dir=^/dev --exclude-dir=^/run --exclude-dir=^/tmp"
CHKROOTKIT_LOG="/var/log/chkrootkit_scan.log"

# === COLORS ===
GREEN="\e[32m"
RED="\e[31m"
RESET="\e[0m"

# === CHECK ROOT ===
if [[ "$EUID" -ne 0 ]]; then
  echo -e "${RED} Please run as root.${RESET}"
  exit 1
fi

echo -e "${GREEN}🔍 Checking required packages...${RESET}"

MISSING=()

for pkg in clamav chkrootkit debsums; do
  if ! dpkg -s "$pkg" &>/dev/null; then
    MISSING+=("$pkg")
  fi
done

if [ ${#MISSING[@]} -gt 0 ]; then
  echo -e "📦 Installing missing packages: ${MISSING[*]}"
  apt update -qq
  apt install -y "${MISSING[@]}"
else
  echo -e "${GREEN}✔ All required packages are installed.${RESET}"
fi

echo "🔄 Restarting clamav-freshclam service to update virus DB..."
systemctl restart clamav-freshclam


# === SETUP ===
mkdir -p "$QUARANTINE_DIR"
chmod 700 "$QUARANTINE_DIR"
mkdir -p "$(dirname "$CLAMAV_LOG")"
mkdir -p "$(dirname "$CHKROOTKIT_LOG")"

echo "[*] Starting full system ClamAV scan at $(date)" | tee -a "$CLAMAV_LOG"

nice -n 19 clamscan -r "$SCAN_DIR" $EXCLUDES --move="$QUARANTINE_DIR" --log="$CLAMAV_LOG" | while read -r line; do
  if echo "$line" | grep -q "FOUND"; then
    INFECTED_FILE=$(echo "$line" | cut -d: -f1)
    echo "[!] ALERT: Infected file moved → $INFECTED_FILE" | tee -a "$CLAMAV_LOG"
  fi
done

echo "[*] ClamAV scan complete at $(date)" | tee -a "$CLAMAV_LOG"
echo

echo "[*] Starting chkrootkit scan at $(date)" | tee -a "$CHKROOTKIT_LOG"
CHKROOTKIT_OUTPUT=$(chkrootkit 2>&1)
echo "$CHKROOTKIT_OUTPUT" | tee -a "$CHKROOTKIT_LOG"
echo "[*] chkrootkit scan finished." | tee -a "$CHKROOTKIT_LOG"

SUSPICIOUS_LINES=$(echo "$CHKROOTKIT_OUTPUT" | grep -iE 'INFECTED|Vulnerable|Trojan|Backdoor|Suspected')
if [ -z "$SUSPICIOUS_LINES" ]; then
  echo "[+] No rootkits or suspicious findings detected by chkrootkit." | tee -a "$CHKROOTKIT_LOG"
  exit 0
fi

echo "[!] Suspicious chkrootkit findings:" | tee -a "$CHKROOTKIT_LOG"
echo "$SUSPICIOUS_LINES" | tee -a "$CHKROOTKIT_LOG"

AFFECTED_BINARIES=()

while IFS= read -r line; do
  matches=$(echo "$line" | grep -oE '(/[a-zA-Z0-9_\-./]+)')
  if [ ! -z "$matches" ]; then
    while IFS= read -r m; do
      AFFECTED_BINARIES+=("$m")
    done <<< "$matches"
  else
    bin=$(echo "$line" | grep -oP 'Checking `\K[^`]+' || true)
    if [ ! -z "$bin" ]; then
      AFFECTED_BINARIES+=("/usr/bin/$bin" "/bin/$bin" "/usr/sbin/$bin" "/sbin/$bin")
    fi
  fi
done <<< "$SUSPICIOUS_LINES"

IFS=$'\n' AFFECTED_BINARIES=($(sort -u <<<"${AFFECTED_BINARIES[*]}"))
unset IFS

echo "[*] Double checking affected files with debsums..." | tee -a "$CHKROOTKIT_LOG"

for file in "${AFFECTED_BINARIES[@]}"; do
  if [ -f "$file" ]; then
    pkg=$(dpkg -S "$file" 2>/dev/null | cut -d: -f1 | head -n1)
    if [ -z "$pkg" ]; then
      echo "⚠ File $file is not owned by any installed package. Manual check recommended." | tee -a "$CHKROOTKIT_LOG"
      continue
    fi
    echo "Checking package $pkg for file integrity..." | tee -a "$CHKROOTKIT_LOG"
    debsums -s "$pkg" | tee -a "$CHKROOTKIT_LOG"
    if [ $? -eq 0 ]; then
      echo "✔ Package $pkg passed integrity check." | tee -a "$CHKROOTKIT_LOG"
    else
      echo " Package $pkg has modified files! Possible compromise." | tee -a "$CHKROOTKIT_LOG"
    fi
  else
    echo "⚠ File $file not found on system." | tee -a "$CHKROOTKIT_LOG"
  fi
done

echo "[*] Rootkit + integrity check complete at $(date)" | tee -a "$CHKROOTKIT_LOG"

