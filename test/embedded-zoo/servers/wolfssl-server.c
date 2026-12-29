/* A minimal TLS 1.2 server on the wolfSSL stack (Debian libwolfssl-dev),
 * through its OpenSSL-compatible API. It serves the certificate from
 * /certs/server.pem and stops once the client stops after the certificate. */
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL ||
        SSL_CTX_use_certificate_file(ctx, "/certs/server.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, "/certs/server.key", SSL_FILETYPE_PEM) != 1) {
        fprintf(stderr, "wolfssl setup failed\n");
        return 1;
    }

    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(4433);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        listen(s, 4) != 0) {
        fprintf(stderr, "wolfssl bind failed\n");
        return 1;
    }

    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) {
            continue;
        }
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, c);
        /* The probe abandons the handshake at the certificate; the error is
         * expected and never blocks for long. */
        (void)SSL_accept(ssl);
        SSL_free(ssl);
        close(c);
    }
}
