/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/loxilb-io/loxilb/api/models"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
)

func postBFDEntry(attr *models.BfdEntry) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/netlox/v1/config/bfd", nil)
	rec := httptest.NewRecorder()
	ConfigPostBFDSession(operations.PostConfigBfdParams{HTTPRequest: req, Attr: attr}, nil).WriteResponse(rec, runtime.JSONProducer())
	return rec
}

// A sourceIp that is not an address is refused with 400 naming the field; it
// does not reach the session layer as an absent source.
func TestBFDSessionMalformedSourceRefused(t *testing.T) {
	old := ApiHooks
	t.Cleanup(func() { ApiHooks = old })
	h := &bfdAddRecorder{}
	ApiHooks = h
	rec := postBFDEntry(&models.BfdEntry{Instance: "default", RemoteIP: "192.0.2.2", SourceIP: "abc", Interval: 200000, RetryCount: 3})
	if rec.Code != http.StatusBadRequest || h.calls != 0 || !strings.Contains(rec.Body.String(), "sourceIp") {
		t.Fatalf("status %d, session-layer calls %d, body %s; want 400 naming sourceIp and no call", rec.Code, h.calls, rec.Body.String())
	}
}

// An omitted sourceIp is not malformed: the request reaches the session
// layer, which decides what an absent source means.
func TestBFDSessionOmittedSourceReachesSessionLayer(t *testing.T) {
	old := ApiHooks
	t.Cleanup(func() { ApiHooks = old })
	h := &bfdAddRecorder{}
	ApiHooks = h
	rec := postBFDEntry(&models.BfdEntry{Instance: "default", RemoteIP: "192.0.2.2", Interval: 200000, RetryCount: 3})
	if rec.Code != http.StatusOK || h.calls != 1 {
		t.Fatalf("status %d, session-layer calls %d; want 200 and one call: %s", rec.Code, h.calls, rec.Body.String())
	}
}
