//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseTLSGroups(t *testing.T) {
	g, err := ParseTLSGroups("")
	require.NoError(t, err)
	assert.Nil(t, g)

	g, err = ParseTLSGroups("default")
	require.NoError(t, err)
	assert.Nil(t, g)

	g, err = ParseTLSGroups(" CNSA ")
	require.NoError(t, err)
	assert.Equal(t, []tls.CurveID{tls.SecP384r1MLKEM1024}, g)

	g, err = ParseTLSGroups("SecP384r1MLKEM1024, secp384r1")
	require.NoError(t, err)
	assert.Equal(t, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}, g)

	g, err = ParseTLSGroups("secp384r1mlkem1024, X25519, SECP384R1")
	require.NoError(t, err)
	assert.Equal(t, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP384}, g, "group names are case-insensitive")
	_, err = ParseTLSGroups("SecP384r1MLKEM1024,bogus")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bogus")
}

func TestTransportWithCAAppliesGroups(t *testing.T) {
	tr := transportWithCA(nil, TLSGroupsCNSA)
	assert.Equal(t, []tls.CurveID{tls.SecP384r1MLKEM1024}, tr.TLSClientConfig.CurvePreferences)
	assert.Nil(t, transportWithCA(nil, nil).TLSClientConfig.CurvePreferences)
}

// negotiated starts a TLS 1.3 server restricted to serverGroups and returns the
// group a client built through the production transport settled on, or an
// error when the handshake fails.
func negotiated(t *testing.T, serverGroups, clientGroups []tls.CurveID) (tls.CurveID, error) {
	t.Helper()
	var got tls.CurveID
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: serverGroups}
	srv.StartTLS()
	defer srv.Close()

	tr := transportWithCA(srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, clientGroups)
	tr.DisableKeepAlives = true
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		got = cs.CurveID
		return nil
	}
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return got, nil
}

func TestCNSAProfileNegotiatesSecP384r1MLKEM1024(t *testing.T) {
	// The server prefers X25519MLKEM768 and offers the CNSA group as well; a
	// client pinned to the CNSA profile must still land on SecP384r1MLKEM1024.
	got, err := negotiated(t, []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}, TLSGroupsCNSA)
	require.NoError(t, err)
	assert.Equal(t, tls.SecP384r1MLKEM1024, got)

	// Sanity: the default client against the same server negotiates the server's
	// preferred hybrid, so the pin above is what made the difference.
	got, err = negotiated(t, []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}, nil)
	require.NoError(t, err)
	assert.Equal(t, tls.X25519MLKEM768, got)
}

func TestCNSAProfileFailsClosedAgainstServerWithoutIt(t *testing.T) {
	_, err := negotiated(t, []tls.CurveID{tls.X25519MLKEM768}, TLSGroupsCNSA)
	require.Error(t, err, "a CNSA-pinned client must not fall back to another group")
}

// An ML-KEM hybrid group exists only in TLS 1.3, so a pin made only of them
// requires 1.3; any other pin or the default keeps 1.2 as the floor.
func TestTransportMinVersionFollowsTheGroupPin(t *testing.T) {
	min := func(groups []tls.CurveID) uint16 {
		return transportWithCA(nil, groups).TLSClientConfig.MinVersion
	}
	assert.Equal(t, uint16(tls.VersionTLS13), min(TLSGroupsCNSA))
	assert.Equal(t, uint16(tls.VersionTLS13), min([]tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}))
	assert.Equal(t, uint16(tls.VersionTLS12), min([]tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}))
	assert.Equal(t, uint16(tls.VersionTLS12), min(nil))
}
