#!/bin/sh
set -eu
# openssl genrsa -out old.key 1024
openssl genrsa -out server.key 2048
openssl ecparam -name prime256v1 -genkey -noout -out ec.key
ssh-keygen -q -N "" \
    -t rsa -b 4096 \
    -f deploy_key
ssh-keygen -t ed25519 -f id_ed25519 && echo done
wg genkey | tee privatekey | wg pubkey > publickey
