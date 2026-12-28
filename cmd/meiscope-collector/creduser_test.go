package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/ct"
	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/receiver"
)

// userSource writes down who asked for what, and holds nothing.
type userSource struct {
	user string
	got  *[]string
}

func (s userSource) For(user string) credential.Source { s.user = user; return s }

func (s userSource) Get(_ context.Context, ref string) (credential.Secret, error) {
	*s.got = append(*s.got, s.user+" "+ref)
	return credential.Secret{}, errors.New("nothing here")
}

func (s userSource) Own(_ context.Context, ref string) (credential.Secret, error) {
	*s.got = append(*s.got, "own "+ref)
	return credential.Secret{}, errors.New("nothing here")
}

// TestEachPartAsksInItsOwnName: a credential that is tied to one part would
// otherwise be refused there, or given to another one.
func TestEachPartAsksInItsOwnName(t *testing.T) {
	ctx, clk := context.Background(), clock.NewFake(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))
	for want, ask := range map[string]func(s userSource) error{
		"adapter:fleet-1 fleet_token": func(s userSource) error {
			_, err := adapter.Config{Name: "fleet-1", Credentials: map[string]string{"token": "fleet_token"}}.Credential(ctx, s, "token")
			return err
		},
		"proxy proxy_login": func(s userSource) error {
			tr, err := egress.Transport(egress.Config{ProxyURL: "http://127.0.0.1:1", CredentialRef: "proxy_login"}, s, egress.Options{})
			if err != nil {
				return err
			}
			_, err = tr.GetProxyConnectHeader(ctx, &url.URL{Host: "127.0.0.1:1"}, "")
			return err
		},
		"ct " + ct.CertSpotterKeyRef: func(s userSource) error {
			_, _, err := ct.NewCertSpotter("https://127.0.0.1:1", http.DefaultTransport, clk, ct.Politeness{}, "test", s).Issuances(ctx, "example.com", "")
			return err
		},
		"receiver push_token": func(s userSource) error {
			r, err := receiver.New(receiver.Config{Enabled: true, Addr: "127.0.0.1:9100", Dir: t.TempDir(), TokenRef: "push_token", RatePerSecond: 1, Burst: 1}, s, clk, func([]byte) error { return nil })
			if err != nil {
				return err
			}
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{}"))
			req.Header.Set("Authorization", "Bearer x")
			rec := httptest.NewRecorder()
			r.Handler().ServeHTTP(rec, req)
			if rec.Code == http.StatusServiceUnavailable {
				return errors.New("no token")
			}
			return nil
		},
		"own spool_key": func(s userSource) error {
			_, err := openBuffer(ctx, envOf(map[string]string{envBufferKeyRef: "spool_key"}), s, buffer.Options{Dir: t.TempDir(), Policy: privacy.Full(), Clock: clk})
			return err
		},
	} {
		var got []string
		err := ask(userSource{got: &got})
		if err == nil || len(got) != 1 || got[0] != want {
			t.Errorf("asked as %q, want %q (%v)", got, want, err)
		}
	}
}
