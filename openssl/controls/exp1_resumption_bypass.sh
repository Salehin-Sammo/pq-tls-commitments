#!/bin/sh
# TLS 1.3 message-presence control, not a complete continuity implementation.
set -eu
cd "$(dirname "$0")"
OPENSSL_BIN=${OPENSSL_BIN:-openssl}
PQ_TLS_PORT=${PQ_TLS_PORT:-44330}
run_dir=$(mktemp -d)
SRV=
cleanup() {
  if [ -n "$SRV" ]; then kill "$SRV" 2>/dev/null || :; wait "$SRV" 2>/dev/null || :; fi
  rm -rf "$run_dir"
}
trap cleanup EXIT HUP INT TERM
# Bind only localhost. Never kill an unrelated server that already owns the port.
"$OPENSSL_BIN" s_server -accept "127.0.0.1:$PQ_TLS_PORT" -cert server.crt -key server.key -tls1_3 -www -quiet >"$run_dir/server.log" 2>&1 &
SRV=$!
sleep 1
if ! kill -0 "$SRV" 2>/dev/null; then cat "$run_dir/server.log"; exit 1; fi
(sleep 3; printf 'Q\n') | perl -e 'alarm shift; exec @ARGV' 15 "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PQ_TLS_PORT" -tls1_3 -CAfile ca.crt -verify_return_error -sess_out "$run_dir/session.pem" -trace >"$run_dir/full.txt" 2>&1
if [ ! -s "$run_dir/session.pem" ]; then cat "$run_dir/full.txt"; echo 'INCONCLUSIVE: no ticket captured'; exit 1; fi
(sleep 2; printf 'Q\n') | perl -e 'alarm shift; exec @ARGV' 15 "$OPENSSL_BIN" s_client -connect "127.0.0.1:$PQ_TLS_PORT" -tls1_3 -CAfile ca.crt -verify_return_error -sess_in "$run_dir/session.pem" -trace >"$run_dir/resumed.txt" 2>&1
f_cert=$(grep -c '^    Certificate, Length=' "$run_dir/full.txt" || :)
r_cert=$(grep -c '^    Certificate, Length=' "$run_dir/resumed.txt" || :)
f_cv=$(grep -c '^    CertificateVerify, Length=' "$run_dir/full.txt" || :)
r_cv=$(grep -c '^    CertificateVerify, Length=' "$run_dir/resumed.txt" || :)
f_fin=$(grep -c '^    Finished, Length=' "$run_dir/full.txt" || :)
r_fin=$(grep -c '^    Finished, Length=' "$run_dir/resumed.txt" || :)
"$OPENSSL_BIN" version
printf 'Message                 Full Resumed\nCertificate             %s %s\nCertificateVerify       %s %s\nFinished                %s %s\n' "$f_cert" "$r_cert" "$f_cv" "$r_cv" "$f_fin" "$r_fin"
if ! grep -q '^New, TLSv1.3' "$run_dir/full.txt" || ! grep -q '^Reused, TLSv1.3' "$run_dir/resumed.txt"; then
  echo 'INVALID: full/resumed session status not established'; exit 1
fi
if [ "$f_cert" -ne 1 ] || [ "$f_cv" -ne 1 ] || [ "$r_cert" -ne 0 ] || [ "$r_cv" -ne 0 ] || [ "$f_fin" -lt 2 ] || [ "$r_fin" -lt 2 ]; then
  echo 'INVALID: required message-presence controls failed'; exit 1
fi
# Optional retained output is an explicit caller-selected, new directory.
if [ -n "${PQ_TLS_EVIDENCE_DIR:-}" ]; then
  if [ -e "$PQ_TLS_EVIDENCE_DIR" ]; then echo 'Refusing to overwrite evidence'; exit 1; fi
  mkdir -p "$PQ_TLS_EVIDENCE_DIR"
  cp "$run_dir/full.txt" "$run_dir/resumed.txt" "$run_dir/server.log" "$PQ_TLS_EVIDENCE_DIR/"
fi
echo 'CONFIRMED: a verified full session resumed with no Certificate or CertificateVerify message.'
