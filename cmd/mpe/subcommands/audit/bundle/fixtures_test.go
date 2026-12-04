//
//  Copyright © Manetu Inc. All rights reserved.
//

package bundle

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	"google.golang.org/protobuf/proto"

	"github.com/manetu/policyengine/internal/audit/evidencetest"
	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

// sealedAtMs is when the fixture roots were sealed (notary_ts_to).
const sealedAtMs = int64(1_700_000_000_000)

var testAlgs = []notaryv1.HashAlgorithm{notaryv1.HashAlgorithm_SHA_384, notaryv1.HashAlgorithm_SHA_256}

// notaryFor returns the deterministic test notary used by every fixture.
func notaryFor(alg notaryv1.HashAlgorithm) *evidencetest.Notary {
	return evidencetest.NewNotary(7, alg)
}

// batchOf seals the given leaves at offsets starting at firstOffset (one per
// leaf) in one root.
func batchOf(n *evidencetest.Notary, o evidencetest.BatchOpts, firstOffset int64, recordPBs ...[]byte) *evidencetest.Batch {
	if o.NotaryTs == 0 {
		o.NotaryTs = sealedAtMs
	}
	leaves := make([]evidencetest.Leaf, len(recordPBs))
	for i, pb := range recordPBs {
		leaves[i] = evidencetest.Leaf{RecordPB: pb, Offset: firstOffset + int64(i)}
	}
	return n.BuildBatch(o, leaves...)
}

// twoRecordBatch seals rec-a and rec-b in one root.
func twoRecordBatch(alg notaryv1.HashAlgorithm) (*evidencetest.Notary, *evidencetest.Batch) {
	n := notaryFor(alg)
	return n, batchOf(n, evidencetest.BatchOpts{}, 0, evidencetest.RecordPB("rec-a", "x"), evidencetest.RecordPB("rec-b", "x"))
}

func pemMLDSA(pub *mldsa.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func pemEd25519(pub ed25519.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func pemECDSA(pub *ecdsa.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func newECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

func writeTempFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

// verifyBundle writes the bundle (as a .mpeb) and the notary's key to a temp dir and runs
// the command with extra args.
func verifyBundle(t *testing.T, n *evidencetest.Notary, b *notaryv1.VerificationBundle, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	args := []string{
		"--bundle", writeTempFile(t, dir, "bundle.mpeb", evidencetest.Marshal(b)),
		"--public-key", writeTempFile(t, dir, "notary.pem", pemMLDSA(n.Pub)),
	}
	return runCmd(t, append(args, extra...))
}

func cloneBundle(b *notaryv1.VerificationBundle) *notaryv1.VerificationBundle {
	return proto.Clone(b).(*notaryv1.VerificationBundle)
}

// freshFlags returns copies of the package-level Flags so each runCmd call
// parses into its own flag instances -- urfave/cli/v3 flags carry parse state
// (e.g. IsSet) on the shared flag struct itself, so reusing Flags's pointers
// directly across calls would leak "was this flag set" state between tests.
func freshFlags() []cli.Flag {
	fresh := make([]cli.Flag, len(Flags))
	for i, f := range Flags {
		switch v := f.(type) {
		case *cli.StringFlag:
			cp := *v
			fresh[i] = &cp
		case *cli.StringSliceFlag:
			cp := *v
			fresh[i] = &cp
		case *cli.BoolFlag:
			cp := *v
			fresh[i] = &cp
		default:
			fresh[i] = f
		}
	}
	return fresh
}

// runCmd drives real cli.Command flag parsing, then calls the testable Run()
// directly so exit codes can be asserted without an os.Exit subprocess.
func runCmd(t *testing.T, args []string) (exitCode int, stdout, stderr string) {
	t.Helper()
	var captured *cli.Command
	cmd := &cli.Command{
		Name:  "verify",
		Flags: freshFlags(),
		Action: func(_ context.Context, c *cli.Command) error {
			captured = c
			return nil
		},
	}
	// The bundle is the positional argument, after the flags; the tests spell
	// it "--bundle <file>" for readability, so move it to the end.
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--bundle" && i+1 < len(args) {
			positional = append(positional, args[i+1])
			i++
			continue
		}
		flagArgs = append(flagArgs, args[i])
	}
	args = append(flagArgs, positional...)
	require.NoError(t, cmd.Run(context.Background(), append([]string{"verify"}, args...)))

	var outBuf, errBuf bytes.Buffer
	code := Run(captured, &outBuf, &errBuf)
	return code, outBuf.String(), errBuf.String()
}
