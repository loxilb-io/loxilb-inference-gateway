/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package handler

import (
	"context"
	"net/http"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/pkg/aikey"
)

// classCheckingHook answers the class write as the key store does: it
// refuses a class the store's own check refuses, and records nothing else.
type classCheckingHook struct {
	*stubClassHook
}

func (s *classCheckingHook) NetTenantClassPatch(_ context.Context, _ string, p cmn.AIClassPatch) error {
	var policy cmn.AIClassPolicy
	if p.PriorityClass != nil {
		policy.PriorityClass = *p.PriorityClass
	}
	_, err := aikey.ValidateClassPolicy(policy)
	return err
}

// A body that carries limits and a class the store refuses answers 400, and
// the tenant's limits are not written: the request changes nothing.
func TestTenantPostWithARefusedClassDoesNotWriteTheLimits(t *testing.T) {
	prev := ApiHooks
	t.Cleanup(func() { ApiHooks = prev })
	hook := &classCheckingHook{stubClassHook: &stubClassHook{}}
	ApiHooks = hook

	code, body := tenantLimitPost(t, `{"tenant_id":"t1","rps":5,"tokens_per_min":1000,"priority_class":"no-such-class"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("answered %d %s, want 400", code, body)
	}
	if hook.limitsSet != 0 {
		t.Errorf("the limits were written %d time(s) by a request that was refused", hook.limitsSet)
	}
}
