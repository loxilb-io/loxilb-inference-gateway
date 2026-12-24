/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package handler

import (
	"errors"
	"testing"
)

// An add under a listed key whose settings differ is refused with one of
// these texts. Each is answered 409 and carried in the body, so that the
// caller reads what to do.
func TestRefusalOfAnItemThatDiffersAnswers409(t *testing.T) {
	for _, text := range []string{
		"fwrule-exist error: cant modify the mark of an existing rule (delete and re-create)",
		"mirr-exist error: cant modify an existing mirror (delete and re-create)",
		"pol-exist error: cant modify an existing policer (delete and re-create)",
	} {
		got := ResultErrorResponseError(errors.New(text))
		if got == nil || got.Code != 409 || got.Result != text {
			t.Errorf("%q is answered %+v, want code 409 with the text as result", text, got)
		}
	}
}
