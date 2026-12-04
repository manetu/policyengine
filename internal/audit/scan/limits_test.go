//
//  Copyright © Manetu Inc. All rights reserved.
//

package scan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReadAllLimited(t *testing.T) {
	if _, err := readAllLimited(strings.NewReader("abcd"), 4); err != nil {
		t.Fatalf("at-limit body should pass: %v", err)
	}
	_, err := readAllLimited(strings.NewReader("abcde"), 4)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("want too-large error, got %v", err)
	}
}

func TestLeavesRowCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i <= maxLeafRows; i++ {
			_, _ = fmt.Fprintf(w, `{"id":"a","seq":%d,"leaf_index":%d,"leaf_hash_b64":"x"}`+"\n", i, i)
		}
	}))
	defer srv.Close()
	c := &NotaryClient{BaseURL: srv.URL}
	_, err := c.Leaves(context.Background(), "r")
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("want too-large error, got %v", err)
	}
}

func TestRecordExistenceRowCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 1+existenceRowSlack+1; i++ {
			_, _ = fmt.Fprintln(w, `{"id":"a","found":false}`)
		}
	}))
	defer srv.Close()
	c := &NotaryClient{BaseURL: srv.URL}
	_, err := c.RecordExistence(context.Background(), []string{"a"}, false)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("want too-large error, got %v", err)
	}
}

func TestClientTimeouts(t *testing.T) {
	if defaultHTTPClient.Timeout <= 0 {
		t.Fatal("default client has no timeout")
	}
	ic, err := NewImmudbClient(ImmudbConfig{Host: "h", Port: 1, AllowInsecure: true})
	if err != nil || ic.HTTPClient.Timeout <= 0 {
		t.Fatalf("immudb client timeout missing: %v", err)
	}
	ic, _ = NewImmudbClient(ImmudbConfig{Host: "h", Port: 1, AllowInsecure: true, Timeout: time.Second})
	if ic.HTTPClient.Timeout != time.Second {
		t.Fatal("configured timeout ignored")
	}
}

func TestPlanMemoryDividesBudgetByWorstCaseHeldResponses(t *testing.T) {
	const gib = int64(1) << 30
	one := planMemory(64*gib, 1, 4)
	many := planMemory(4*gib, 16, 4)
	if one.existenceBody <= many.existenceBody || one.leavesBody < many.leavesBody {
		t.Fatalf("more concurrency must not allow bigger responses: one=%+v many=%+v", one, many)
	}
	// Few partitions and a large budget: caps reach the ceilings, not beyond.
	if one.existenceBody != maxExistenceBodyBytes || one.leavesBody != maxLeavesBodyBytes {
		t.Fatalf("a single partition should get the ceilings, got %+v", one)
	}
	// The product of caps and worst-case held responses stays within the budget
	// (here the floors do not bind).
	const conc, k = 16, 4
	held := int64(conc * (k + 1))
	total := held*many.leavesBody + held*int64(existenceChunkBuffer+2)*many.existenceBody
	if total > 4*gib {
		t.Fatalf("worst case %d bytes exceeds the 4 GiB budget (%+v)", total, many)
	}
}

func TestPlanMemoryFloorsAndDefaults(t *testing.T) {
	tiny := planMemory(1, 1024, 1024)
	if tiny.existenceBody != minExistenceBodyBytes || tiny.leavesBody != minLeavesBodyBytes {
		t.Fatalf("floors must hold when the budget is too small, got %+v", tiny)
	}
	if def := planMemory(0, 16, 4); def != planMemory(DefaultMaxMemoryBytes, 16, 4) {
		t.Fatalf("a zero budget means the default, got %+v", def)
	}
	var zero memoryLimits
	if zero.leaves() != maxLeavesBodyBytes || zero.existence() != maxExistenceBodyBytes {
		t.Fatal("unplanned limits must fall back to the ceilings")
	}
}

func TestRecordExistenceBodyCapIsPerCallAndTyped(t *testing.T) {
	row := `{"id":"a","found":true,"leaf_hash_b64":"x","signature_b64":"y","record_pb_gz":"` + strings.Repeat("A", 4096) + `"}` + "\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, row) }))
	defer srv.Close()
	c := &NotaryClient{BaseURL: srv.URL}

	if _, err := c.recordExistenceLimited(context.Background(), []string{"a"}, false, int64(len(row))); err != nil {
		t.Fatalf("a response exactly at the cap must pass: %v", err)
	}
	_, err := c.recordExistenceLimited(context.Background(), []string{"a"}, false, int64(len(row))-1)
	if !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("want errBodyTooLarge, got %v", err)
	}
	if _, err := c.RecordExistence(context.Background(), []string{"a"}, false); err != nil {
		t.Fatalf("the public method uses the default cap: %v", err)
	}
}

func TestLeavesBodyCapIsPerCallAndTyped(t *testing.T) {
	row := `{"id":"a","seq":1,"leaf_index":0,"leaf_hash_b64":"x"}` + "\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, row) }))
	defer srv.Close()
	c := &NotaryClient{BaseURL: srv.URL}

	if _, err := c.leavesLimited(context.Background(), "r", int64(len(row))); err != nil {
		t.Fatalf("a response exactly at the cap must pass: %v", err)
	}
	_, err := c.leavesLimited(context.Background(), "r", int64(len(row))-1)
	if !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("want errBodyTooLarge, got %v", err)
	}
}
