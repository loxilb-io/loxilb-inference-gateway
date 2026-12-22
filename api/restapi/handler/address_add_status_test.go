/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/runtime/middleware"
	"github.com/loxilb-io/loxilb/api/models"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
)

// Adding an address that is already on the interface succeeds. A missing
// interface answers 404; any other failure answers an error status. Either
// carries its reason, not 200 with "fail".
func TestAddressAddStatus(t *testing.T) {
	old := addrAddNoHook
	t.Cleanup(func() { addrAddNoHook = old })
	post := map[string]func() middleware.Responder{
		"ipv4": func() middleware.Responder {
			a, d := "192.0.2.10/24", "eth0"
			req := httptest.NewRequest(http.MethodPost, "/netlox/v1/config/ipv4address", nil)
			return ConfigPostIPv4Address(operations.PostConfigIpv4addressParams{HTTPRequest: req, Attr: &models.IPV4AddressEntry{IPAddress: &a, Dev: &d}}, nil)
		},
		"ipv6": func() middleware.Responder {
			a, d := "2001:db8::10/64", "eth0"
			req := httptest.NewRequest(http.MethodPost, "/netlox/v1/config/ipv6address", nil)
			return ConfigPostIPv6Address(operations.PostConfigIpv6addressParams{HTTPRequest: req, Attr: &models.IPV6AddressEntry{IPAddress: &a, Dev: &d}}, nil)
		},
	}
	for family, call := range post {
		for _, tc := range []struct {
			name string
			err  error
			code int
		}{
			{"already present", syscall.EEXIST, http.StatusOK},
			{"no such device", syscall.ENODEV, http.StatusNotFound},
			{"other failure", errors.New("netlink: operation failed"), 0}, // any error status
		} {
			t.Run(family+"/"+tc.name, func(t *testing.T) {
				addrAddNoHook = func(string, string) error { return tc.err }
				rec := httptest.NewRecorder()
				call().WriteResponse(rec, runtime.JSONProducer())
				if (tc.code != 0 && rec.Code != tc.code) || (tc.code == 0 && rec.Code < http.StatusBadRequest) {
					t.Fatalf("status %d, want %d (0: any error status): %s", rec.Code, tc.code, rec.Body.String())
				}
				if tc.code == http.StatusOK {
					var body struct {
						Result string `json:"result"`
					}
					if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Result != "Success" {
						t.Fatalf("body %s, want result Success", rec.Body.String())
					}
				} else if !strings.Contains(rec.Body.String(), tc.err.Error()) {
					t.Fatalf("body %s does not carry the reason %q", rec.Body.String(), tc.err.Error())
				}
			})
		}
	}
}
