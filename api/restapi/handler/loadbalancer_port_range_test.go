/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-openapi/runtime"
)

// A service port outside 0..65535 is refused with 400 before the rule layer,
// not narrowed to its low 16 bits.
func TestLoadbalancerServicePortOutOfRangeRefused(t *testing.T) {
	prev := ApiHooks
	defer func() { ApiHooks = prev }()
	for _, tc := range []struct{ name, ports string }{
		{"port above 65535", `"port":65536`},
		{"negative port", `"port":-1`},
		{"portMax above 65535", `"port":8080,"portMax":70000`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubLbAddHook{}
			ApiHooks = stub
			raw := `{"serviceArguments":{"externalIP":"20.20.20.5",` + tc.ports + `,"protocol":"tcp"},` +
				`"endpoints":[{"endpointIP":"127.0.0.1","targetPort":8081,"weight":1}]}`
			rec := httptest.NewRecorder()
			ConfigPostLoadbalancer(connectionLimitCreateParams(t, raw), nil).WriteResponse(rec, runtime.JSONProducer())
			if stub.captured != nil {
				t.Fatalf("reached the rule layer as port %d, portMax %d", stub.captured.Serv.ServPort, stub.captured.Serv.ServPortMax)
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body.String())
			}
		})
	}
}
