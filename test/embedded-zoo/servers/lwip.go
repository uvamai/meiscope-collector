//go:build lwipserver

// Command lwip is a tiny TLS server with a very small connection table, in the
// style of an embedded lwIP host: it answers a few connections and resets the
// rest, so the probe's single handshake is served and nothing more is kept.
// It is built only with -tags lwipserver (test/embedded-zoo/Dockerfile.lwip),
// so the plain module build never compiles it.
package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net"
)

func main() {
	cert := flag.String("cert", "/certs/server.pem", "certificate PEM")
	key := flag.String("key", "/certs/server.key", "key PEM")
	addr := flag.String("addr", ":4433", "listen address")
	max := flag.Int("max", 4, "connections served before the rest are reset")
	flag.Parse()

	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	served := 0
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		if served >= *max {
			// A full connection table: reset the newcomer without reading it.
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
			continue
		}
		served++
		go func() {
			defer func() { _ = c.Close() }()
			_ = tls.Server(c, cfg).Handshake()
		}()
	}
}
