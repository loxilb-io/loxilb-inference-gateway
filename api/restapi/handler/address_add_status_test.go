/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package handler

import (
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
// interface answers 404 with its reason. A failure nothing classifies answers
// 500 with a reference to the log line, and not the internal error text.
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
			name   string
			err    error
			code   int
			has    []string
			hasNot []string
		}{
			{"already present", syscall.EEXIST, http.StatusOK, []string{"Success"}, nil},
			{"no such device", syscall.ENODEV, http.StatusNotFound, []string{syscall.ENODEV.Error()}, nil},
			{"other failure", errors.New("netlink: operation failed"), http.StatusInternalServerError, []string{"ref"}, []string{"netlink: operation failed"}},
		} {
			t.Run(family+"/"+tc.name, func(t *testing.T) {
				addrAddNoHook = func(string, string) error { return tc.err }
				rec := httptest.NewRecorder()
				call().WriteResponse(rec, runtime.JSONProducer())
				if rec.Code != tc.code {
					t.Fatalf("status %d, want %d: %s", rec.Code, tc.code, rec.Body.String())
				}
				for _, s := range tc.has {
					if !strings.Contains(rec.Body.String(), s) {
						t.Errorf("body %s does not carry %q", rec.Body.String(), s)
					}
				}
				for _, s := range tc.hasNot {
					if strings.Contains(rec.Body.String(), s) {
						t.Errorf("body %s carries %q", rec.Body.String(), s)
					}
				}
			})
		}
	}
}
