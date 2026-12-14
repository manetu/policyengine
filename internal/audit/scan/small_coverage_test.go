//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	notaryv1 "github.com/manetu/policyengine/pkg/protos/manetu/policyengine/notary/v1"
)

func TestJSONUtilGetters(t *testing.T) {
	m, err := decodeJSONMap([]byte(`{"s":"x","n":12,"str":"34","big":99999999999999999999,"f":1.5,"b":true,"nil":null}`))
	require.NoError(t, err)

	_, err = decodeJSONMap([]byte(`{`))
	require.Error(t, err)

	s, ok := getString(m, "s")
	assert.True(t, ok)
	assert.Equal(t, "x", s)
	for _, k := range []string{"missing", "nil", "n"} {
		_, ok = getString(m, k)
		assert.False(t, ok, k)
	}
	_, ok = getString(nil, "s")
	assert.False(t, ok)

	i, ok := getInt64(m, "n")
	assert.True(t, ok)
	assert.EqualValues(t, 12, i)
	i, ok = getInt64(m, "str")
	assert.True(t, ok)
	assert.EqualValues(t, 34, i)
	for _, k := range []string{"missing", "nil", "big", "f", "b"} {
		_, ok = getInt64(m, k)
		assert.False(t, ok, k)
	}
	m["bad"] = "not-a-number"
	_, ok = getInt64(m, "bad")
	assert.False(t, ok)
	_, ok = getInt64(nil, "n")
	assert.False(t, ok)
	_, ok = getInt64(map[string]interface{}{"n": json.Number("1")}, "n")
	assert.True(t, ok)
}

func TestMalformedHeadErrorMessage(t *testing.T) {
	var err error = &MalformedHeadError{Partition: 4, Detail: "bad envelope"}
	assert.Equal(t, "anchor-head for partition 4 is malformed: bad envelope", err.Error())
	var mh *MalformedHeadError
	assert.True(t, errors.As(err, &mh))
}

func TestCoveredRangeRejectsOffsetsBeyondInt64(t *testing.T) {
	from, to, ok := coveredRange(&notaryv1.SignedRoot{FromSeq: 3, ToSeq: 9})
	assert.True(t, ok)
	assert.EqualValues(t, 3, from)
	assert.EqualValues(t, 9, to)

	_, _, ok = coveredRange(&notaryv1.SignedRoot{FromSeq: math.MaxInt64 + 1})
	assert.False(t, ok)
	_, _, ok = coveredRange(&notaryv1.SignedRoot{ToSeq: math.MaxUint64})
	assert.False(t, ok)
}

// A range the scan cannot represent fails closed: the root that carries it is a
// contiguity finding (once), and the root after it is not blamed again.
func TestCheckOffsetOrderingFailsClosedOnUnrepresentableRanges(t *testing.T) {
	ps := &partitionScan{col: newFindingCollector(nil, 0)}
	big := EnumeratedRoot{RootID: "big", Root: &notaryv1.SignedRoot{TreeSize: 1, FromSeq: math.MaxUint64, ToSeq: math.MaxUint64}}
	ok := EnumeratedRoot{RootID: "ok", Root: &notaryv1.SignedRoot{TreeSize: 1, FromSeq: 1, ToSeq: 1}}
	checkOffsetOrdering(0, ps, big, &ok)
	assert.Equal(t, 1, ps.nfindings, "a range beyond int64 must not be skipped")
	checkOffsetOrdering(0, ps, ok, &big)
	assert.Equal(t, 1, ps.nfindings, "the root after it is not blamed again")
	assert.Zero(t, ps.nonLeafOffsets)
}

func TestFetchStoredRecord(t *testing.T) {
	ctx := context.Background()
	newNS := func(t *testing.T) (*fakeNotaryServer, *NotaryClient) {
		ns := newFakeNotaryServer(t)
		return ns, ns.client()
	}
	const id = "rec-1"

	t.Run("found", func(t *testing.T) {
		ns, c := newNS(t)
		ns.existence[id] = RecordExistenceRow{ID: id, Found: true}
		pb, err := FetchStoredRecord(ctx, c, id)
		require.NoError(t, err)
		assert.Equal(t, recordPBFor(id), pb)
	})
	t.Run("not found yields nil", func(t *testing.T) {
		ns, c := newNS(t)
		ns.existence[id] = RecordExistenceRow{ID: id, Found: false}
		pb, err := FetchStoredRecord(ctx, c, id)
		require.NoError(t, err)
		assert.Nil(t, pb)
	})
	t.Run("no content yields nil", func(t *testing.T) {
		ns, c := newNS(t)
		ns.existence[id] = RecordExistenceRow{ID: id, Found: true}
		ns.noContent[id] = true
		pb, err := FetchStoredRecord(ctx, c, id)
		require.NoError(t, err)
		assert.Nil(t, pb)
	})
	t.Run("undecodable base64 yields nil", func(t *testing.T) {
		ns, c := newNS(t)
		ns.existence[id] = RecordExistenceRow{ID: id, Found: true}
		ns.content[id] = "!!! not base64 !!!"
		pb, err := FetchStoredRecord(ctx, c, id)
		require.NoError(t, err)
		assert.Nil(t, pb)
	})
	t.Run("not gzip yields nil", func(t *testing.T) {
		ns, c := newNS(t)
		ns.existence[id] = RecordExistenceRow{ID: id, Found: true}
		ns.content[id] = base64.StdEncoding.EncodeToString([]byte("plain bytes, not gzip"))
		pb, err := FetchStoredRecord(ctx, c, id)
		require.NoError(t, err)
		assert.Nil(t, pb)
	})
	t.Run("transport failure is an error", func(t *testing.T) {
		ns, c := newNS(t)
		ns.Close()
		_, err := FetchStoredRecord(ctx, c, id)
		require.ErrorContains(t, err, "re-fetching record")
	})
}

func TestGunzipLimitedTruncatedStream(t *testing.T) {
	full, err := base64.StdEncoding.DecodeString(gzipB64(t, make([]byte, 4096)))
	require.NoError(t, err)
	_, err = gunzipLimited(full[:len(full)-10], 1<<20)
	require.Error(t, err)
	assert.NotErrorIs(t, err, errRecordTooLarge)

	_, err = gunzipLimited(full, 16)
	assert.ErrorIs(t, err, errRecordTooLarge)
}

// A root listed under the wrong partition whose object-key timestamp also
// disagrees with its signature reports both problems in one finding.
func TestScanRootWithPartitionAndKeyTimestampMismatchReportsBoth(t *testing.T) {
	kp, anchor, ns := setupClean(t)
	r := resigned(kp, anchor.windows[0][1], func(r *notaryv1.SignedRoot) { r.Partition = 1 })
	r.HasKeyTS, r.KeyTS = true, 7
	anchor.windows[0][1] = r
	res, err := Scan(context.Background(), Config{
		Partitions: []int{0}, FromTS: 0, ToTS: 10000,
		Anchor: anchor, Notary: ns.client(), NotaryPubKey: kp.ring,
	})
	require.NoError(t, err)
	var found bool
	for _, f := range res.Findings {
		if f.Kind == KindListingMismatch && f.RootID == "root-1" &&
			strings.Contains(f.Detail, "differs from the partition") && strings.Contains(f.Detail, "; object key timestamp") {
			found = true
		}
	}
	assert.True(t, found, "%+v", res.Findings)
}
