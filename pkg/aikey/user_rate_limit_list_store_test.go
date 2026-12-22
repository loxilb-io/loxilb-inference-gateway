/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package aikey

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// The tenant's user rate-limit list carries each user's model limits, the
// same ones the per-user read returns: each limit once, none missing. A user
// without model limits lists none. The same user name in another tenant has
// its own limits, and they stay out of this tenant's list.
func TestUserRateLimitListCarriesModelLimits(t *testing.T) {
	svc := storeFixture(t)
	ctx := context.Background()
	for _, e := range []cmn.UserRateLimitEntry{
		{TenantID: "t1", UserID: "alice", RPS: 5, ModelLimits: []cmn.UserModelRateLimit{
			{Model: "mistral-7b", TokensPerMin: 300}, {Model: "llama-70b", TokensPerMin: 400}}},
		{TenantID: "t1", UserID: "bob", RPS: 3},
		{TenantID: "t2", UserID: "alice", RPS: 2, ModelLimits: []cmn.UserModelRateLimit{
			{Model: "llama-70b", TokensPerMin: 100}}},
	} {
		if err := svc.SetUserRateLimit(ctx, e); err != nil {
			t.Fatalf("set %s/%s: %v", e.TenantID, e.UserID, err)
		}
	}
	list, err := svc.ListUserRateLimits(ctx, "t1")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("list: %d rows, want 2: %+v", len(list), list)
	}
	want := map[string]string{"alice": "llama-70b=400,mistral-7b=300", "bob": ""}
	for _, row := range list {
		one, err := svc.GetUserRateLimitEntry(ctx, "t1", row.UserID)
		if err != nil {
			t.Fatalf("get %s: %v", row.UserID, err)
		}
		got, read := modelLimitSet(row.ModelLimits), modelLimitSet(one.ModelLimits)
		if got != read || got != want[row.UserID] {
			t.Errorf("user %s: list carries model limits [%s], per-user read [%s], want [%s]", row.UserID, got, read, want[row.UserID])
		}
		delete(want, row.UserID)
	}
	if len(want) != 0 {
		t.Errorf("users missing from the list: %v", want)
	}
	other, err := svc.ListUserRateLimits(ctx, "t2")
	if err != nil || len(other) != 1 || other[0].UserID != "alice" || modelLimitSet(other[0].ModelLimits) != "llama-70b=100" {
		t.Errorf("tenant t2 list: %+v, %v; want alice with llama-70b=100 only", other, err)
	}
}

func modelLimitSet(ms []cmn.UserModelRateLimit) string {
	s := make([]string, 0, len(ms))
	for _, m := range ms {
		s = append(s, fmt.Sprintf("%s=%d", m.Model, m.TokensPerMin))
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}
