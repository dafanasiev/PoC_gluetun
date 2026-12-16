#!/usr/bin/env bash

cleanup() {
    docker compose down -v
    exit 1
}

# Catch Ctrl+C (SIGINT)
trap cleanup SIGINT

set -xue

OVPN_FILE=*.ovpn

VPN_SRV_NAME=$(awk '$1 ~ /^remote$/ {print $2}' $OVPN_FILE)
VPN_SRV_PORT=$(awk '$1 ~ /^remote$/ {print $3}' $OVPN_FILE)

VPN_SRV_IP=$(dig +short $VPN_SRV_NAME | tail -n1)
sed "s/^remote\s.*/remote $VPN_SRV_IP $VPN_SRV_PORT/" $OVPN_FILE > $XDG_RUNTIME_DIR/gluetun.ovpn

docker compose down -v
docker compose up
