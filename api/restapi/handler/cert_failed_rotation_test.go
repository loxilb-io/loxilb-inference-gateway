/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package handler

import (
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/loxilb-io/loxilb/api/models"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	cmn "github.com/loxilb-io/loxilb/common"
)

// certRotationEnv gives the handlers a managed directory of the test's own
// with one stored server certificate whose two files are on disk, and
// returns that certificate's directory.
func certRotationEnv(t *testing.T, certID string) string {
	t.Helper()
	prevDir, prevRotate := certManagedDir, certRotateMaterial
	certManagedDir = t.TempDir()
	dir := filepath.Join(certManagedDir, certID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"server.crt": "previous certificate", "server.key": "previous key"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	certStoreMu.Lock()
	certStore[certID] = &cmn.CertArg{CertId: certID, Usage: cmn.CertUsageServer}
	certStoreMu.Unlock()
	t.Cleanup(func() {
		certManagedDir, certRotateMaterial = prevDir, prevRotate
		certStoreMu.Lock()
		delete(certStore, certID)
		certStoreMu.Unlock()
	})
	return dir
}

// certRotationPut sends a rotation of a server certificate. The material has
// the armor the handler checks and no more: nothing here parses it.
func certRotationPut(t *testing.T, certID string) int {
	t.Helper()
	usage := cmn.CertUsageServer
	crt := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("new certificate")}))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("new key")}))
	code, _ := renderResponder(t, ConfigPutCert(operations.PutConfigCertCertIDParams{
		HTTPRequest: httptest.NewRequest(http.MethodPut, "/netlox/v1/config/cert/"+certID, nil),
		CertID:      certID,
		Attr:        &models.Cert{Usage: &usage, CertPem: &crt, KeyPem: &key},
	}, nil))
	return code
}

func certFileContent(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(data)
}

// A rotation that the data plane refuses answers 400, and the managed
// directory still holds the certificate and the key it held before.
func TestCertRotationThatTheDataPlaneRefusesKeepsThePreviousFiles(t *testing.T) {
	dir := certRotationEnv(t, "rotation-refused")
	certRotateMaterial = func(string) error { return errors.New("rotate refused") }

	if code := certRotationPut(t, "rotation-refused"); code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", code)
	}
	if got := certFileContent(t, dir, "server.crt"); got != "previous certificate" {
		t.Errorf("server.crt after the refused rotation is not the previous certificate")
	}
	if got := certFileContent(t, dir, "server.key"); got != "previous key" {
		t.Errorf("server.key after the refused rotation is not the previous key")
	}
}

// A rotation whose key cannot be written answers 400 without reaching the
// data plane, and the certificate on disk is still the previous one: a new
// certificate beside the previous key is a pair that does not match.
func TestCertRotationWhoseKeyCannotBeWrittenKeepsThePreviousCertificate(t *testing.T) {
	dir := certRotationEnv(t, "key-unwritable")
	rotations := 0
	certRotateMaterial = func(string) error {
		rotations++
		return nil
	}
	// The key is written to this name first and renamed; a directory of that
	// name makes the write fail, for root as for any other user.
	if err := os.Mkdir(filepath.Join(dir, "server.key.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}

	if code := certRotationPut(t, "key-unwritable"); code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", code)
	}
	if rotations != 0 {
		t.Errorf("the data plane was asked to rotate %d time(s) after the failed write", rotations)
	}
	if got := certFileContent(t, dir, "server.crt"); got != "previous certificate" {
		t.Errorf("server.crt after the failed key write is not the previous certificate")
	}
	if got := certFileContent(t, dir, "server.key"); got != "previous key" {
		t.Errorf("server.key after the failed key write is not the previous key")
	}
}
