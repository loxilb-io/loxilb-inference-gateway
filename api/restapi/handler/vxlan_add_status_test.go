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
)

// A VxLAN bridge add that fails answers the status its cause names, not 200
// with "fail": 409 when the bridge exists, 404 when the endpoint interface is
// missing, 403 when it has no local IPv4 address, 500 otherwise.
func TestVxLANAddStatus(t *testing.T) {
	old := vxlanBridgeAddNoHook
	t.Cleanup(func() { vxlanBridgeAddNoHook = old })
	for _, tc := range []struct {
		name      string
		ret, code int
	}{
		{"created", 0, http.StatusOK},
		{"bridge exists", 409, http.StatusConflict},
		{"endpoint interface missing", 404, http.StatusNotFound},
		{"no local IPv4 address", 403, http.StatusForbidden},
		{"other failure", -1, http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vxlanBridgeAddNoHook = func(int, string) int { return tc.ret }
			id, ep := int64(100), "eth0"
			req := httptest.NewRequest(http.MethodPost, "/netlox/v1/config/tunnel/vxlan", nil)
			rec := httptest.NewRecorder()
			ConfigPostVxLAN(operations.PostConfigTunnelVxlanParams{HTTPRequest: req, Attr: &models.VxlanBridgeEntry{VxlanID: &id, EpIntf: &ep}}, nil).WriteResponse(rec, runtime.JSONProducer())
			if rec.Code != tc.code {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.code, rec.Body.String())
			}
		})
	}
}
