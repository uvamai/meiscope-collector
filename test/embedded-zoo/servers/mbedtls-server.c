/* A minimal TLS 1.2 server on the mbedTLS stack (Debian libmbedtls-dev, 2.x).
 * It serves the certificate from /certs/server.pem and stops talking once the
 * client stops after the server certificate. */
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#include <stdio.h>
#include <string.h>

int main(void) {
    const char *pers = "embedded-zoo";
    mbedtls_net_context listen_fd, client_fd;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt srvcert;
    mbedtls_pk_context pkey;

    mbedtls_net_init(&listen_fd);
    mbedtls_net_init(&client_fd);
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&srvcert);
    mbedtls_pk_init(&pkey);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    if (mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                              (const unsigned char *)pers, strlen(pers)) != 0 ||
        mbedtls_x509_crt_parse_file(&srvcert, "/certs/server.pem") != 0 ||
        mbedtls_pk_parse_keyfile(&pkey, "/certs/server.key", NULL) != 0 ||
        mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0 ||
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg) != 0 ||
        mbedtls_ssl_conf_own_cert(&conf, &srvcert, &pkey) != 0 ||
        mbedtls_ssl_setup(&ssl, &conf) != 0 ||
        mbedtls_net_bind(&listen_fd, NULL, "4433", MBEDTLS_NET_PROTO_TCP) != 0) {
        fprintf(stderr, "mbedtls setup failed\n");
        return 1;
    }

    for (;;) {
        if (mbedtls_net_accept(&listen_fd, &client_fd, NULL, 0, NULL) != 0) {
            continue;
        }
        mbedtls_ssl_session_reset(&ssl);
        mbedtls_ssl_set_bio(&ssl, &client_fd, mbedtls_net_send, mbedtls_net_recv, NULL);
        /* The probe abandons the handshake at the certificate; the error is
         * expected and this loop never blocks for long. */
        (void)mbedtls_ssl_handshake(&ssl);
        mbedtls_ssl_close_notify(&ssl);
        mbedtls_net_free(&client_fd);
    }
}
