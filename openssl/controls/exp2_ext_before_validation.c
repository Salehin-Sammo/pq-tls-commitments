/*
 * EXPERIMENT 2 -- does a per-CertificateEntry extension reach application code
 * BEFORE the certificate chain is validated?
 *
 * Claim under test (Finding #1, draft-sheffer-tls-pqc-continuity-02 3.6-2):
 *   "If the algorithm_validity_period is zero, the client MUST clear the cached
 *    information for this server."
 * triggered on RECEIPT of the pq_cert_available extension in the server's
 * Certificate message. The counter-objection is that RFC 8446 4.4.2.4 imposes no
 * ordering, so a client that validates the chain FIRST is immune.
 *
 * This program settles the question for OpenSSL empirically, using the public
 * SSL_CTX_add_custom_ext() API in the SSL_EXT_TLS1_3_CERTIFICATE context -- which
 * is exactly the API an implementer of the draft would use -- against the real
 * ML-DSA-65 chain in this testbed.
 *
 * Two runs:
 *   RUN A (attack)  -- client has an EMPTY trust store, so chain validation MUST fail.
 *   RUN B (control) -- client trusts the CA, so the handshake MUST succeed.
 * Run B exists to prove the instrumentation itself works: if the extension callback
 * never fired in EITHER run, run A's silence would mean nothing. Per the discipline
 * note in EXPERIMENT_LOG.md: require positive evidence, never infer from absence.
 *
 * Build:
 *   cc -o exp2 exp2_ext_before_validation.c \
 *      -I/opt/homebrew/opt/openssl@3.6/include \
 *      -L/opt/homebrew/opt/openssl@3.6/lib -lssl -lcrypto
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509_vfy.h>

/* TBD by IANA in the draft; any unassigned value serves for this test. */
#define PQ_CERT_AVAILABLE 0xFDFD

static int seq;
static char log_buf[64][160];
static int log_n;

static void ev(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(log_buf[log_n], sizeof(log_buf[0]), "  [%d] ", ++seq);
    vsnprintf(log_buf[log_n] + n, sizeof(log_buf[0]) - n, fmt, ap);
    va_end(ap);
    log_n++;
}

/* Server side: attach algorithm_validity_period = 0 to the first CertificateEntry. */
static const unsigned char withdrawal[4] = { 0, 0, 0, 0 };

static int srv_add(SSL *s, unsigned int t, unsigned int ctx,
                   const unsigned char **out, size_t *outlen,
                   X509 *x, size_t chainidx, int *al, void *arg)
{
    if (!(ctx & SSL_EXT_TLS1_3_CERTIFICATE) || chainidx != 0)
        return 0;                       /* first CertificateEntry only, per 3.3 */
    *out = withdrawal;
    *outlen = sizeof(withdrawal);
    ev("SERVER: attached pq_cert_available{algorithm_validity_period=0} "
       "to CertificateEntry[%zu]", chainidx);
    return 1;
}

static int cli_add(SSL *s, unsigned int t, unsigned int ctx,
                   const unsigned char **out, size_t *outlen,
                   X509 *x, size_t chainidx, int *al, void *arg)
{
    if (!(ctx & SSL_EXT_CLIENT_HELLO))
        return 0;
    *out = NULL; *outlen = 0;           /* empty in ClientHello, per 3.3 */
    return 1;
}

/* The event under test: the draft's MUST-clear would be executed right here. */
static int cli_parse(SSL *s, unsigned int t, unsigned int ctx,
                     const unsigned char *in, size_t inlen,
                     X509 *x, size_t chainidx, int *al, void *arg)
{
    if (!(ctx & SSL_EXT_TLS1_3_CERTIFICATE))
        return 1;
    unsigned long v = inlen == 4
        ? ((unsigned long)in[0] << 24 | (unsigned long)in[1] << 16 |
           (unsigned long)in[2] << 8 | in[3])
        : (unsigned long)-1;
    ev("CLIENT: pq_cert_available parse callback FIRED on CertificateEntry[%zu], "
       "algorithm_validity_period=%lu  <-- 3.6-2 MUST-clear executes here",
       chainidx, v);
    return 1;
}

/* Wraps the whole chain-validation call made from ssl_verify_cert_chain(). */
static int cli_verify(X509_STORE_CTX *ctx, void *arg)
{
    /* Positive evidence, captured in BOTH runs, that the credential actually
     * under validation is the ML-DSA-65 chain -- on a failed handshake OpenSSL
     * drops session->peer, so this cannot be read afterwards. */
    X509 *leaf = X509_STORE_CTX_get0_cert(ctx);
    EVP_PKEY *pk = leaf ? X509_get0_pubkey(leaf) : NULL;
    ev("CLIENT: chain validation ENTERED (X509_verify_cert); leaf sig_alg=%s key=%s",
       leaf ? OBJ_nid2sn(X509_get_signature_nid(leaf)) : "?",
       pk ? EVP_PKEY_get0_type_name(pk) : "?");
    int ok = X509_verify_cert(ctx);
    ev("CLIENT: chain validation RESULT = %s%s%s", ok == 1 ? "PASS" : "FAIL",
       ok == 1 ? "" : " -- ",
       ok == 1 ? "" : X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)));
    return ok;
}

static void bail(const char *what)
{
    fprintf(stderr, "FATAL: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(2);
}

/* Returns 1 if the handshake completed on both sides, 0 if it failed. */
static int run(int trust_ca, const char *label)
{
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    if (!sctx || !cctx) bail("SSL_CTX_new");

    SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION);

    if (SSL_CTX_use_certificate_chain_file(sctx, "server.crt") != 1)
        bail("load server.crt");
    if (SSL_CTX_use_PrivateKey_file(sctx, "server.key", SSL_FILETYPE_PEM) != 1)
        bail("load server.key");

    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_cert_verify_callback(cctx, cli_verify, NULL);
    if (trust_ca && SSL_CTX_load_verify_locations(cctx, "ca.crt", NULL) != 1)
        bail("load ca.crt");
    /* When !trust_ca the store is left empty: validation cannot succeed. */

    if (SSL_CTX_add_custom_ext(sctx, PQ_CERT_AVAILABLE,
                               SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE,
                               srv_add, NULL, NULL, NULL, NULL) != 1)
        bail("server add_custom_ext");
    if (SSL_CTX_add_custom_ext(cctx, PQ_CERT_AVAILABLE,
                               SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE,
                               cli_add, NULL, NULL, cli_parse, NULL) != 1)
        bail("client add_custom_ext");

    SSL *ssrv = SSL_new(sctx), *scli = SSL_new(cctx);
    if (!ssrv || !scli) bail("SSL_new");
    BIO *bsrv = NULL, *bcli = NULL;
    if (BIO_new_bio_pair(&bsrv, 262144, &bcli, 262144) != 1)
        bail("BIO_new_bio_pair");
    SSL_set_bio(ssrv, bsrv, bsrv);
    SSL_set_bio(scli, bcli, bcli);
    SSL_set_accept_state(ssrv);
    SSL_set_connect_state(scli);

    int cdone = 0, sdone = 0, stalled = 0, failed = 0;
    for (int i = 0; i < 200 && !(cdone && sdone) && !failed; i++) {
        int progress = 0;
        if (!cdone) {
            int r = SSL_do_handshake(scli);
            if (r == 1) { cdone = 1; progress = 1; }
            else {
                int e = SSL_get_error(scli, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    ev("CLIENT: handshake ABORTED (SSL_get_error=%d)", e);
                    failed = 1;
                }
            }
        }
        if (!sdone && !failed) {
            int r = SSL_do_handshake(ssrv);
            if (r == 1) { sdone = 1; progress = 1; }
            else {
                int e = SSL_get_error(ssrv, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    /* Server sees the client's alert; not the event of interest. */
                    sdone = -1;
                }
            }
        }
        if (!progress && ++stalled > 8) break;
    }

    printf("\n--- %s ---\n", label);
    for (int i = 0; i < log_n; i++) puts(log_buf[i]);
    printf("  RESULT: client handshake %s\n",
           cdone ? "COMPLETED" : "FAILED");
    printf("  EVIDENCE: negotiated protocol = %s\n", SSL_get_version(scli));
    log_n = 0;

    SSL_free(scli); SSL_free(ssrv);
    SSL_CTX_free(cctx); SSL_CTX_free(sctx);
    return cdone;
}

int main(void)
{
    printf("OpenSSL runtime: %s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("Question: does a per-CertificateEntry extension reach application code\n"
           "          BEFORE the certificate chain is validated?\n");

    int b = run(1, "RUN B (CONTROL): client trusts the CA -- handshake must SUCCEED");
    seq = 0;
    int a = run(0, "RUN A (ATTACK): empty trust store -- chain validation must FAIL");

    printf("\n=======================================================================\n");
    if (!b) {
        printf(" INCONCLUSIVE: the control run did not complete. The instrumentation\n"
               " itself is unproven, so run A tells us nothing.\n");
        return 1;
    }
    if (a) {
        printf(" INVALID: run A completed. The trust store was not actually empty,\n"
               " so no failing-validation case was exercised.\n");
        return 1;
    }
    printf(" Control completed and attack failed, as required. Read the event\n"
           " ordering in RUN A above: the extension callback number vs. the chain\n"
           " validation number is the answer.\n");
    printf("=======================================================================\n");
    return 0;
}
