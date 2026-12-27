package submit_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestSubmitRefusesPrivateKeyMaterial: a batch with PEM private-key armour
// in any observation field is not encoded, so nothing reaches the core.
func TestSubmitRefusesPrivateKeyMaterial(t *testing.T) {
	core := newCore(t)
	cl, err := submit.New(core.URL, core.Client(), privacy.Full())
	if err != nil {
		t.Fatal(err)
	}
	// The armour is assembled at run time so that the source holds no
	// key-shaped literal for secret scanners to flag.
	for _, kind := range []string{"", "EC ", "ENCRYPTED ", "OPENSSH "} {
		armour := "-----BEGIN " + kind + "PRIVATE" + " KEY-----"
		bad := ctObservation(2)
		bad.Target.Path = armour
		obs := []submit.Observation{ctObservation(0), ctObservation(1), bad}
		_, err := cl.Submit(context.Background(), obs)
		if !errors.Is(err, submit.ErrPrivateKeyMaterial) || !strings.Contains(err.Error(), "observation 2") {
			t.Fatalf("%s: err %v", armour, err)
		}
		if err := submit.CheckObservations(obs); !errors.Is(err, submit.ErrPrivateKeyMaterial) {
			t.Fatalf("CheckObservations: %v", err)
		}
	}
	if n := len(core.Batches()); n != 0 {
		t.Fatalf("%d batches reached the core", n)
	}
	// Public certificate armour is not a key.
	ok := ctObservation(0)
	ok.Target.Path = "-----BEGIN CERTIFICATE-----"
	if err := submit.CheckObservations([]submit.Observation{ok}); err != nil {
		t.Fatalf("certificate armour refused: %v", err)
	}
}

// TestSubmitRefusesPrivateKeyMaterialInByteFields: armour placed directly
// in a []byte/[][]byte field (ServedChain, CTEntry.LogID) is refused too,
// not only when it is in a string field (SENT-1). JSON base64-encodes
// those fields, which would hide literal armour from a scan of the
// marshalled JSON; guard.go must scan their raw bytes instead.
func TestSubmitRefusesPrivateKeyMaterialInByteFields(t *testing.T) {
	armour := []byte("-----BEGIN PRIVATE KEY-----")

	servedChain := ctObservation(1)
	servedChain.ServedChain = [][]byte{armour}

	logID := ctObservation(1)
	logID.CTEntry.LogID = armour

	for name, bad := range map[string]submit.Observation{
		"ServedChain":   servedChain,
		"CTEntry.LogID": logID,
	} {
		t.Run(name, func(t *testing.T) {
			core := newCore(t)
			cl, err := submit.New(core.URL, core.Client(), privacy.Full())
			if err != nil {
				t.Fatal(err)
			}
			obs := []submit.Observation{ctObservation(0), bad}
			if _, err := cl.Submit(context.Background(), obs); !errors.Is(err, submit.ErrPrivateKeyMaterial) || !strings.Contains(err.Error(), "observation 1") {
				t.Fatalf("err %v", err)
			}
			if err := submit.CheckObservations(obs); !errors.Is(err, submit.ErrPrivateKeyMaterial) {
				t.Fatalf("CheckObservations: %v", err)
			}
			if n := len(core.Batches()); n != 0 {
				t.Fatalf("%d batches reached the core", n)
			}
		})
	}
}
