#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Related Linux source (v7.3-rc4): crypto/asymmetric_keys/x509_cert_parser.c
# (the id-ml-dsa-44/65/87 certificates Linux accepts).
# Linux kernel credits: see LICENSES.md.
#
# Regenerate the ML-DSA certificate chain fixtures (RFC 9881 profile:
# id-ml-dsa-44/65/87, parameters absent, pure ML-DSA with an empty
# context) with OpenSSL >= 3.5, from fixed FIPS 204 seeds and with
# deterministic signing, so a rerun reproduces the same bytes:
#
#   mldsa87_root.der  self-signed ML-DSA-87 CA
#   mldsa65_int.der   ML-DSA-65 CA, issued by the root
#   mldsa44_leaf.der  ML-DSA-44 server certificate for narf.test,
#                     issued by the intermediate
#
# The leaf's seed is the one `tls_mldsa_tests.rs` signs its
# CertificateVerify with. Run from an empty scratch directory:
#   sh mldsa_certs.sh && cp mldsa*.der <repo>/net/src/tls_fixtures/
set -eu

seed() { # <first byte> : 32 bytes first, first+1, ...
    i=0; s=""
    while [ $i -lt 32 ]; do s="$s$(printf %02x $(( ($1 + i) & 255 )))"; i=$((i + 1)); done
    echo "$s"
}

NB=20261216000000Z
NA=20411216000000Z
SIG="-sigopt deterministic:1"

openssl genpkey -algorithm ML-DSA-87 -pkeyopt hexseed:"$(seed 0x87)" -out root.key
openssl genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:"$(seed 0x65)" -out int.key
openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:"$(seed 0x44)" -out leaf.key

cat > ca.ext <<EOT
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOT
cat > leaf.ext <<EOT
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:narf.test
EOT

openssl req -new -key root.key -subj "/CN=NARF ML-DSA Test Root" -out root.csr
openssl x509 -req -in root.csr -key root.key $SIG -set_serial 0x4d4c0087 \
    -not_before $NB -not_after $NA -extfile ca.ext -outform der -out mldsa87_root.der
openssl x509 -inform der -in mldsa87_root.der -out root.pem

openssl req -new -key int.key -subj "/CN=NARF ML-DSA Test Intermediate" -out int.csr
openssl x509 -req -in int.csr -CA root.pem -CAkey root.key $SIG -set_serial 0x4d4c0065 \
    -not_before $NB -not_after $NA -extfile ca.ext -outform der -out mldsa65_int.der
openssl x509 -inform der -in mldsa65_int.der -out int.pem

openssl req -new -key leaf.key -subj "/CN=narf.test" -out leaf.csr
openssl x509 -req -in leaf.csr -CA int.pem -CAkey int.key $SIG -set_serial 0x4d4c0044 \
    -not_before $NB -not_after $NA -extfile leaf.ext -outform der -out mldsa44_leaf.der
openssl x509 -inform der -in mldsa44_leaf.der -out leaf.pem

openssl verify -x509_strict -attime 1798761600 -CAfile root.pem -untrusted int.pem leaf.pem
