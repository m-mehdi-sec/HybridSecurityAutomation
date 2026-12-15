#!/usr/bin/env bash

# Simulated values for LINUX01.
hostname="LINUX01"
os="Linux"
firewall_enabled=true
disk_free_percent=28

# Simulated values for LINUX02.
hostname2="LINUX02"
firewall_enabled2=false
disk_free_percent2=12

# printf writes a JSON array containing both objects to stdout.
printf '[{"hostname":"%s","os":"%s","firewall_enabled":%s,"disk_free_percent":%d},{"hostname":"%s","os":"%s","firewall_enabled":%s,"disk_free_percent":%d}]\n' \
  "$hostname" "$os" "$firewall_enabled" "$disk_free_percent" \
  "$hostname2" "$os" "$firewall_enabled2" "$disk_free_percent2"