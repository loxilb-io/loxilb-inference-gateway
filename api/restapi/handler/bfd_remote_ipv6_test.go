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
// 400 whatever the source, and never reaches the session layer; an IPv4
// remote with an IPv4 source reaches it once.
func TestBFDSessionIPv6RemoteRefused(t *testing.T) {
	old := ApiHooks
	t.Cleanup(func() { ApiHooks = old })
	for _, tc := range []struct {
		name, remote, source string
		code, calls          int
	}{
		{"IPv6 remote, IPv6 source", "2001:db8::2", "2001:db8::1", http.StatusBadRequest, 0},
		{"IPv6 remote, IPv4 source", "2001:db8::2", "192.0.2.1", http.StatusBadRequest, 0},
		{"IPv6 remote, source omitted", "2001:db8::2", "", http.StatusBadRequest, 0},
		{"IPv4 remote, IPv4 source", "192.0.2.2", "192.0.2.1", http.StatusOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &bfdAddRecorder{}
			ApiHooks = h
			req := httptest.NewRequest(http.MethodPost, "/netlox/v1/config/bfd", nil)
			attr := &models.BfdEntry{Instance: "default", RemoteIP: tc.remote, SourceIP: tc.source, Interval: 200000, RetryCount: 3}
			rec := httptest.NewRecorder()
			ConfigPostBFDSession(operations.PostConfigBfdParams{HTTPRequest: req, Attr: attr}, nil).WriteResponse(rec, runtime.JSONProducer())
			if rec.Code != tc.code || h.calls != tc.calls {
				t.Fatalf("status %d, session-layer calls %d; want %d and %d: %s", rec.Code, h.calls, tc.code, tc.calls, rec.Body.String())
			}
		})
	}
}
