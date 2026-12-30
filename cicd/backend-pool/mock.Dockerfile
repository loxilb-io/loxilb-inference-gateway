# The mock backends and the client of backend-pool: python3, python3-h2 for the
# HTTP/2 rows of arm gates, and openssl, which writes the scenario's self-signed
# certificate.
FROM ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-h2 openssl && rm -rf /var/lib/apt/lists/*
