/* Local PSK-origin regression. The runner snapshots the existing BIO transport helper. */
#define main retained_overlap_main
#include "overlap_support.c"
#undef main

struct connection { struct pair io; unsigned certificates, signatures; };

static void count_messages(int sent, int version, int type, const void *buf,
                           size_t len, SSL *ssl, void *arg) {
    struct connection *c=arg;
    message(sent,version,type,buf,len,ssl,&c->io);
    if (!sent && type==SSL3_RT_HANDSHAKE && len) {
        const unsigned char *p=buf;
        c->certificates += p[0]==SSL3_MT_CERTIFICATE;
        c->signatures += p[0]==SSL3_MT_CERTIFICATE_VERIFY;
    }
}

static void connect_pair(struct connection *c, struct store *state,
                         const char *crt, const char *key, const char *roots,
                         SSL_CTX *retained_server, int advertise, int pq_offer) {
    memset(c,0,sizeof(*c));cert_path=crt;key_path=key;ca_path=roots;
    init(&c->io,advertise?COMMIT:0,1,state);
    c->io.send_extension=advertise;
    if (retained_server) {
        SSL_free(c->io.server);SSL_CTX_free(c->io.sc);
        c->io.sc=retained_server;CHECK(SSL_CTX_up_ref(retained_server));
        c->io.server=SSL_new(retained_server);CHECK(c->io.server);
        BIO *in=BIO_new(BIO_s_mem()),*out=BIO_new(BIO_s_mem());CHECK(in && out);
        BIO_set_mem_eof_return(in,-1);BIO_set_mem_eof_return(out,-1);
        SSL_set_bio(c->io.server,in,out);SSL_set_accept_state(c->io.server);
    }
    CHECK(SSL_set1_groups_list(c->io.client,"X25519MLKEM768"));
    CHECK(SSL_set1_groups_list(c->io.server,"X25519MLKEM768"));
    if(pq_offer) CHECK(SSL_set1_sigalgs_list(c->io.client,"mldsa65"));
    SSL_set_msg_callback(c->io.client,count_messages);
    SSL_set_msg_callback_arg(c->io.client,c);
}

static void accepted(struct connection *c, int reused) {
    CHECK(c->io.client_done && c->io.server_done && !c->io.failed);
    CHECK(SSL_get_verify_result(c->io.client)==X509_V_OK);
    CHECK(SSL_session_reused(c->io.client)==reused);
    const char *group=SSL_group_to_name(c->io.client,SSL_get_negotiated_group(c->io.client));
    CHECK(group && strcmp(group,"X25519MLKEM768")==0);
    printf("  reused=%d Certificate=%u CV=%u group=%s\n",reused,
           c->certificates,c->signatures,group);
}

static SSL_SESSION *save_ticket(struct connection *c) {
    while(pump(c->io.server,c->io.client)) {}
    unsigned char data;size_t got=0;
    ERR_clear_error();int ret=SSL_read_ex(c->io.client,&data,1,&got);
    CHECK(ret==0 && SSL_get_error(c->io.client,ret)==SSL_ERROR_WANT_READ);
    SSL_SESSION *session=SSL_get1_session(c->io.client);
    CHECK(session && SSL_SESSION_is_resumable(session));
    return session;
}

static int pq_origin(SSL_SESSION *session) {
    X509 *cert=SSL_SESSION_get0_peer(session);
    EVP_PKEY *key=cert?X509_get0_pubkey(cert):NULL;
    CHECK(key);
    return EVP_PKEY_is_a(key,"ML-DSA-65");
}

int main(int argc,char **argv) {
    if(argc!=6) {
        fprintf(stderr,"usage: %s classical.crt classical.key pq.crt pq.key roots.pem\n",argv[0]);
        return 2;
    }
    const char *ec_crt=argv[1],*ec_key=argv[2],*pq_crt=argv[3],*pq_key=argv[4],*roots=argv[5];
    struct store state={0,0};
    struct connection origin,legitimate,inherited,strict,wrong_ticket,pq_resume;
    printf("OpenSSL runtime: %s\n",OpenSSL_version(OPENSSL_VERSION));

    puts("SETUP classical origin in the impostor's server context");
    connect_pair(&origin,&state,ec_crt,ec_key,roots,NULL,0,0);
    drive(&origin.io,0);accepted(&origin,0);
    CHECK(!origin.io.parsed && origin.certificates==1 && origin.signatures==1);
    SSL_SESSION *old=save_ticket(&origin);CHECK(!pq_origin(old));

    puts("SETUP genuine PQ full handshake records a commitment");
    connect_pair(&legitimate,&state,pq_crt,pq_key,roots,NULL,1,1);
    drive(&legitimate.io,0);accepted(&legitimate,0);commit(&legitimate.io,&state);
    CHECK(state.preserve==COMMIT && state.restore==COMMIT);
    SSL_SESSION *pq=save_ticket(&legitimate);CHECK(pq_origin(pq));

    puts("CASE inherited classical-origin PSK after PQ commitment");
    connect_pair(&inherited,&state,ec_crt,ec_key,roots,origin.io.sc,0,1);
    CHECK(SSL_set_session(inherited.io.client,old));
    drive(&inherited.io,0);accepted(&inherited,1);
    CHECK(inherited.certificates==0 && inherited.signatures==0 && !inherited.io.parsed);
    CHECK(!pq_origin(old) && state.preserve==COMMIT);
    puts("  CASE PASS: PQ-only signature offers do not reject this PSK origin");

    puts("CASE origin policy declines old PSK and permits genuine PQ fallback");
    CHECK(state.preserve && !pq_origin(old));
    connect_pair(&strict,&state,pq_crt,pq_key,roots,legitimate.io.sc,1,1);
    drive(&strict.io,0);accepted(&strict,0);commit(&strict.io,&state);
    CHECK(strict.certificates==1 && strict.signatures==1 && state.preserve==COMMIT);
    puts("  CASE PASS: declined classical-origin ticket; full PQ authentication succeeds");

    puts("CASE impostor context cannot resume unrelated PQ-origin ticket");
    connect_pair(&wrong_ticket,&state,ec_crt,ec_key,roots,origin.io.sc,0,1);
    CHECK(SSL_set_session(wrong_ticket.io.client,pq));
    drive(&wrong_ticket.io,0);
    CHECK(wrong_ticket.io.failed && !wrong_ticket.io.client_done);
    CHECK(!SSL_session_reused(wrong_ticket.io.client) && state.preserve==COMMIT);
    puts("  CASE PASS: unknown ticket cannot resume; PQ-only full fallback cannot complete");

    puts("CASE genuine context resumes its PQ-origin ticket");
    connect_pair(&pq_resume,&state,pq_crt,pq_key,roots,legitimate.io.sc,1,1);
    CHECK(SSL_set_session(pq_resume.io.client,pq));
    drive(&pq_resume.io,0);accepted(&pq_resume,1);
    CHECK(pq_resume.certificates==0 && pq_resume.signatures==0 && pq_origin(pq));
    CHECK(state.preserve==COMMIT);
    puts("  CASE PASS: PQ-origin resumption remains enabled");

    free_pair(&pq_resume.io);free_pair(&wrong_ticket.io);free_pair(&strict.io);
    free_pair(&inherited.io);free_pair(&legitimate.io);free_pair(&origin.io);
    SSL_SESSION_free(pq);SSL_SESSION_free(old);
    puts("PASS: four PSK-policy probes; two setup handshakes; unchanged TLS records");
    return 0;
}
