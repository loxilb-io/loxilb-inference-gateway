/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package handler

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-openapi/runtime/middleware"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	cmn "github.com/loxilb-io/loxilb/common"
)

// bgpStartupProbe ends a BGP change at its first step, the startup wait, so
// a test sees whether the handler got that far without running the change.
type bgpStartupProbe struct {
	cmn.NetHookInterface
	reached bool
}

var errBGPProbeStop = errors.New("probe: stop at the startup wait")

func (h *bgpStartupProbe) NetBGPWaitForStartup() error { h.reached = true; return errBGPProbeStop }

// remoteAs is optional on a neighbor delete. Without it the handler reaches
// the BGP layer instead of failing on the absent parameter.
func TestBGPNeighDeleteWithoutRemoteAs(t *testing.T) {
	old := ApiHooks
	t.Cleanup(func() { ApiHooks = old })
	h := &bgpStartupProbe{}
	ApiHooks = h
	req := httptest.NewRequest(http.MethodDelete, "/netlox/v1/config/bgp/neigh/192.0.2.1", nil)
	var res middleware.Responder
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("handler panicked without remoteAs: %v", r)
			}
		}()
		res = ConfigDeleteBGPNeigh(operations.DeleteConfigBgpNeighIPAddressParams{HTTPRequest: req, IPAddress: "192.0.2.1"}, nil)
	}()
	if !h.reached {
		t.Fatalf("handler answered %T without reaching the BGP layer", res)
	}
}
