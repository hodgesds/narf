#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Related Linux source (v7.3-rc4): crypto/asymmetric_keys/x509_cert_parser.c,
# crypto/rsassa-pkcs1.c.
# Linux kernel credits: see LICENSES.md.
#
# Regenerate the RSA and NIST P-384/P-521 fixtures of
# `tls_sig_api_tests.rs` with OpenSSL (3.x). Key generation, PSS salts
# and ECDSA nonces are random, so a rerun gives new bytes; the tests
# depend only on openssl having made them:
#
#   rsa3072_pss_root.der    self-signed RSA-3072 CA, RSASSA-PSS with
#                           SHA-384 / MGF1-SHA-384 / salt 48
#   rsa_leaf_sha384.der     RSA-2048 leaf (example.com), issued by the
#                           root, sha384WithRSAEncryption
#   rsa_leaf_sha512.der     the same leaf key, sha512WithRSAEncryption
#   rsa_leaf_pss256.der     the same leaf key, RSASSA-PSS SHA-256 / salt 32
#   rsa_leaf_pss384.sig     the leaf key's rsa_pss_rsae_sha384 signature
#   rsa_leaf_pss512.sig     ... and rsa_pss_rsae_sha512 signature over
#                           "NARF TLS rsa_pss_rsae signature"
#   ec521_root.der          self-signed P-521 CA, ecdsa-with-SHA512
#   ec384_leaf.der          P-384 leaf (example.com), issued by it,
#                           ecdsa-with-SHA512
#   ec384_leaf.sig          the leaf key's ecdsa_secp384r1_sha384
#                           signature over "NARF TLS ecdsa signature"
#
# Run from an empty scratch directory:
#   sh api_certs.sh && cp rsa*.der rsa*.sig ec*.der ec*.sig <repo>/net/src/tls_fixtures/
set -eu

NB=20261216000000Z
NA=20411216000000Z

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out root.key
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out leaf.key

cat > ca.ext <<EOT
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
EOT
cat > leaf.ext <<EOT
basicConstraints = critical, CA:FALSE
subjectAltName = DNS:example.com
EOT

PSS384="-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 -sigopt rsa_mgf1_md:sha384"
PSS256="-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -sigopt rsa_mgf1_md:sha256"

openssl req -new -key root.key -subj "/CN=NARF RSA-PSS Test Root" -out root.csr
openssl x509 -req -in root.csr -key root.key -sha384 $PSS384 -set_serial 0x52530001 \
    -not_before $NB -not_after $NA -extfile ca.ext -outform der -out rsa3072_pss_root.der
openssl x509 -inform der -in rsa3072_pss_root.der -out root.pem

openssl req -new -key leaf.key -subj "/CN=example.com" -out leaf.csr
for v in 384 512; do
    openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -sha$v -set_serial 0x52530$v \
        -not_before $NB -not_after $NA -extfile leaf.ext -outform der -out rsa_leaf_sha$v.der
done
openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -sha256 $PSS256 -set_serial 0x52530256 \
    -not_before $NB -not_after $NA -extfile leaf.ext -outform der -out rsa_leaf_pss256.der

printf 'NARF TLS rsa_pss_rsae signature' > msg
openssl dgst -sha384 -sign leaf.key -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 \
    -sigopt rsa_mgf1_md:sha384 -out rsa_leaf_pss384.sig msg
openssl dgst -sha512 -sign leaf.key -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:64 \
    -sigopt rsa_mgf1_md:sha512 -out rsa_leaf_pss512.sig msg

for f in rsa_leaf_sha384 rsa_leaf_sha512 rsa_leaf_pss256; do
    openssl x509 -inform der -in $f.der -out $f.pem
    openssl verify -x509_strict -attime 1798761600 -CAfile root.pem $f.pem
done
openssl x509 -in rsa_leaf_sha384.pem -pubkey -noout > leaf.pub
openssl dgst -sha384 -verify leaf.pub -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48 \
    -sigopt rsa_mgf1_md:sha384 -signature rsa_leaf_pss384.sig msg
openssl dgst -sha512 -verify leaf.pub -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:64 \
    -sigopt rsa_mgf1_md:sha512 -signature rsa_leaf_pss512.sig msg

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out ec521.key
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out ec384.key
openssl req -new -key ec521.key -subj "/CN=NARF P-521 Test Root" -out ec521.csr
openssl x509 -req -in ec521.csr -key ec521.key -sha512 -set_serial 0x45430521 \
    -not_before $NB -not_after $NA -extfile ca.ext -outform der -out ec521_root.der
openssl x509 -inform der -in ec521_root.der -out ec521.pem
openssl req -new -key ec384.key -subj "/CN=example.com" -out ec384.csr
openssl x509 -req -in ec384.csr -CA ec521.pem -CAkey ec521.key -sha512 -set_serial 0x45430384 \
    -not_before $NB -not_after $NA -extfile leaf.ext -outform der -out ec384_leaf.der
openssl x509 -inform der -in ec384_leaf.der -out ec384_leaf.pem
openssl verify -x509_strict -attime 1798761600 -CAfile ec521.pem ec384_leaf.pem
printf 'NARF TLS ecdsa signature' > ecmsg
openssl dgst -sha384 -sign ec384.key -out ec384_leaf.sig ecmsg
openssl x509 -in ec384_leaf.pem -pubkey -noout > ec384.pub
openssl dgst -sha384 -verify ec384.pub -signature ec384_leaf.sig ecmsg
