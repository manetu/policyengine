//
//  Copyright © Manetu Inc. All rights reserved.
//

package verifyio

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSanitize(t *testing.T) {
	require.Equal(t, "ok", Sanitize("ok"))
	require.Equal(t, `a\x1b[31mb`, Sanitize("a\x1b[31mb"))
	require.Equal(t, `x\u202ey`, Sanitize("x\u202ey"))
}

func TestOnUsageErrorExitsThree(t *testing.T) {
	var code = -1
	old := Exit
	Exit = func(c int) { code = c }
	defer func() { Exit = old }()
	_ = OnUsageError(context.Background(), nil, errors.New("flag provided but not defined: -bogus"), true)
	require.Equal(t, ExitUsage, code)
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestCleanOnlyIfDelivered(t *testing.T) {
	t.Parallel()
	var stderr bytes.Buffer

	ok := &TrackingWriter{W: &bytes.Buffer{}}
	_, _ = ok.Write([]byte("x"))
	assert.Equal(t, 0, CleanOnlyIfDelivered(0, ok, &stderr))

	bad := &TrackingWriter{W: failingWriter{}}
	_, _ = bad.Write([]byte("x"))
	assert.Equal(t, ExitUsage, CleanOnlyIfDelivered(0, bad, &stderr))
	assert.Contains(t, stderr.String(), "not reporting success")
	// A non-zero code already signals a problem and is kept.
	assert.Equal(t, 2, CleanOnlyIfDelivered(2, bad, &stderr))
}

func TestEscapeJSONUnprintable(t *testing.T) {
	t.Parallel()
	require.Equal(t, `a\u009bb\u007f`, EscapeJSONUnprintable("a\u009bb\u007f"))
	// Bidi overrides, zero-width and tag characters are not printable either, and
	// a character beyond the BMP becomes a surrogate pair.
	require.Equal(t, `a\u202eb\u200bc\udb40\udc01d`, EscapeJSONUnprintable("a\u202eb\u200bc\U000E0001d"))
	// Printable text, non-ASCII included, and the indentation newline are kept.
	require.Equal(t, "{\n  \"k\": \"héllo 日本\"\n}", EscapeJSONUnprintable("{\n  \"k\": \"héllo 日本\"\n}"))
}
