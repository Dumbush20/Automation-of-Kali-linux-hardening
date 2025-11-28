
#!/bin/bash

backup="/home/kali/Downloads/ /root /boot"
local_dest="/mnt/backup"
datetime=$(date +%A-%Y-%m-%d_%H-%M-%S)
hostname=$(hostname -s)
archive="$hostname-$datetime.tgz"

mkdir -p "$local_dest"
tar czf "$local_dest/$archive" $backup

echo "Backup archive created at $local_dest/$archive"

rclone copy "$local_dest/$archive" gdrive_encrypted:Backups

echo "Backup uploaded to Google Drive in folder 'Backups'"

