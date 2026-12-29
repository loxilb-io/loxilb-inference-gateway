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
	"github.com/go-openapi/runtime/middleware"
	"github.com/go-openapi/strfmt"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
)

// bindMirror runs the request binding of POST /config/mirror on a body.
func bindMirror(body string) (*http.Request, error) {
	req := httptest.NewRequest(http.MethodPost, "/netlox/v1/config/mirror", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	route := &middleware.MatchedRoute{}
	route.Consumer, route.Formats = runtime.JSONConsumer(), strfmt.Default
	params := operations.NewPostConfigMirrorParams()
	return req, params.BindRequest(req, route)
}

// What the schema of a mirror does not allow is answered 422 before the
// handler runs, with the field in the message.
func TestMirrorBindingRefusesWhatTheSchemaExcludes(t *testing.T) {
	const target = `"targetObject":{"attachment":1,"mirrObjName":"hs1"}`
	const span = `"mirrorInfo":{"type":0,"port":"hs0"}`
	for _, tc := range []struct{ name, body, field string }{
		{"rspan", `{"mirrorIdent":"m1","mirrorInfo":{"type":1,"port":"hs0"},` + target + `}`, "mirrorInfo.type"},
		{"erspan", `{"mirrorIdent":"m1","mirrorInfo":{"type":2,"port":"hs0","tunnelID":7},` + target + `}`, "mirrorInfo.type"},
		{"unknown-type", `{"mirrorIdent":"m1","mirrorInfo":{"type":3,"port":"hs0"},` + target + `}`, "mirrorInfo.type"},
		{"rule", `{"mirrorIdent":"m1",` + span + `,"targetObject":{"attachment":0,"mirrObjName":"rule1"}}`, "targetObject.attachment"},
		{"unknown-attachment", `{"mirrorIdent":"m1",` + span + `,"targetObject":{"attachment":2,"mirrObjName":"hs1"}}`, "targetObject.attachment"},
		{"no-mirrorInfo", `{"mirrorIdent":"m1",` + target + `}`, "mirrorInfo"},
		{"no-port", `{"mirrorIdent":"m1","mirrorInfo":{"type":0},` + target + `}`, "mirrorInfo.port"},
		{"empty-port", `{"mirrorIdent":"m1","mirrorInfo":{"type":0,"port":""},` + target + `}`, "mirrorInfo.port"},
		{"no-ident", `{` + span + `,` + target + `}`, "mirrorIdent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := bindMirror(tc.body)
			if err == nil {
				t.Fatal("the body reached the handler")
			}
			rec := httptest.NewRecorder()
			ServeAPIError(rec, req, err)
			if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), tc.field+" in body") {
				t.Fatalf("status %d, body %s; want 422 naming %s", rec.Code, rec.Body.String(), tc.field)
			}
		})
	}
	t.Run("span-on-a-port-passes", func(t *testing.T) {
		if _, err := bindMirror(`{"mirrorIdent":"m1",` + span + `,` + target + `}`); err != nil {
			t.Fatalf("a supported mirror was refused: %v", err)
		}
	})
}
