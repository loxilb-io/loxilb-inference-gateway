/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/loxilb-io/loxilb/api/models"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	cmn "github.com/loxilb-io/loxilb/common"
)

type bfdAddRecorder struct {
	cmn.NetHookInterface
	calls int
}

func (h *bfdAddRecorder) NetBFDAdd(*cmn.BFDMod) (int, error) { h.calls++; return 0, nil }

// BFD sessions run over IPv4 only. An IPv6 remote address is refused with
// 400 and never reaches the session layer.
func TestBFDSessionIPv6RemoteRefused(t *testing.T) {
	old := ApiHooks
	t.Cleanup(func() { ApiHooks = old })
	h := &bfdAddRecorder{}
	ApiHooks = h
	req := httptest.NewRequest(http.MethodPost, "/netlox/v1/config/bfd", nil)
	attr := &models.BfdEntry{Instance: "default", RemoteIP: "2001:db8::2", SourceIP: "2001:db8::1", Interval: 200000, RetryCount: 3}
	rec := httptest.NewRecorder()
	ConfigPostBFDSession(operations.PostConfigBfdParams{HTTPRequest: req, Attr: attr}, nil).WriteResponse(rec, runtime.JSONProducer())
	if rec.Code != http.StatusBadRequest || h.calls != 0 {
		t.Fatalf("status %d, session-layer calls %d; want 400 and none: %s", rec.Code, h.calls, rec.Body.String())
	}
}
