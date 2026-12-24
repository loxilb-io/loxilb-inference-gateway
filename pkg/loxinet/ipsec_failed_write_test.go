/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinet

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// ipsecTestHandler returns a handler that writes to the two given files and
// starts nothing: no tunnel is added with success, so no reload is scheduled.
func ipsecTestHandler(confPath, secretsPath string) *IPsecH {
	return &IPsecH{confPath: confPath, secretsPath: secretsPath, tunnels: make(map[string]*cmn.IPsecTunnel), certificates: make(map[string]*cmn.IPsecCertificate)}
}

// ipsecUnwritablePath returns a path below a regular file. No write to it
// succeeds, for root as for any other user.
func ipsecUnwritablePath(t *testing.T, name string) string {
	t.Helper()
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(blocker, name)
}

// ipsecStoredTunnel is a tunnel as the handler holds it after an add.
func ipsecStoredTunnel(name, remoteIP string) *cmn.IPsecTunnel {
	return &cmn.IPsecTunnel{IPsecTunnelMod: cmn.IPsecTunnelMod{Name: name, LocalIP: "192.0.2.1", RemoteIP: remoteIP, AuthMode: "psk", PSK: "first-value", Auto: "start"}}
}

// ipsecConnNames returns the names of the conn sections of a config file,
// sorted: the file is written from a map, so their order is not fixed.
func ipsecConnNames(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the config: %v", err)
	}
	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "conn ") {
			names = append(names, strings.TrimSpace(strings.TrimPrefix(line, "conn ")))
		}
	}
	sort.Strings(names)
	return names
}

// An add whose secrets cannot be written fails, and the config file holds
// the tunnels that were there before it and not the refused one.
func TestIPsecTunnelAddThatFailsLeavesNoConnInTheConfig(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "ipsec.conf")
	h := ipsecTestHandler(confPath, ipsecUnwritablePath(t, "ipsec.secrets"))
	h.tunnels["t0"] = ipsecStoredTunnel("t0", "192.0.2.2")
	if err := h.generateStrongSwanConfig(); err != nil {
		t.Fatalf("write the config of the stored tunnel: %v", err)
	}

	_, err := h.NetIPsecTunnelAdd(&cmn.IPsecTunnelMod{Name: "t1", LocalIP: "192.0.2.1", RemoteIP: "192.0.2.3", AuthMode: "psk", PSK: "second-value"})
	if err == nil {
		t.Fatalf("an add whose secrets cannot be written was accepted")
	}
	if _, listed := h.tunnels["t1"]; listed {
		t.Errorf("the refused tunnel is listed")
	}
	if got := ipsecConnNames(t, confPath); !reflect.DeepEqual(got, []string{"t0"}) {
		t.Errorf("conn sections of the config after the failed add: %v, want [t0]", got)
	}
}

// An update whose config cannot be written fails, and the secrets file
// still holds the entry of the stored tunnel.
func TestIPsecTunnelUpdateThatFailsKeepsTheStoredSecret(t *testing.T) {
	secretsPath := filepath.Join(t.TempDir(), "ipsec.secrets")
	h := ipsecTestHandler(ipsecUnwritablePath(t, "ipsec.conf"), secretsPath)
	h.tunnels["t1"] = ipsecStoredTunnel("t1", "192.0.2.2")
	if err := h.generateStrongSwanSecrets("t1", "first-value", "192.0.2.1", "192.0.2.2", "", "", "start"); err != nil {
		t.Fatalf("write the secret of the stored tunnel: %v", err)
	}

	_, err := h.NetIPsecTunnelUpdate(&cmn.IPsecTunnelMod{Name: "t1", LocalIP: "192.0.2.1", RemoteIP: "192.0.2.2", AuthMode: "psk", PSK: "second-value"})
	if err == nil {
		t.Fatalf("an update whose config cannot be written was accepted")
	}
	if got := h.tunnels["t1"]; got == nil || got.PSK != "first-value" {
		t.Errorf("the handler no longer holds the stored tunnel as it was")
	}
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read the secrets: %v", err)
	}
	if !strings.Contains(string(data), `192.0.2.1 192.0.2.2 : PSK "first-value"`) {
		t.Errorf("the secrets file lost the entry of the stored tunnel after the failed update")
	}
}

// An update whose secrets cannot be written fails, and the config file
// describes the stored tunnel and not the refused one.
func TestIPsecTunnelUpdateThatFailsLeavesTheConfigOfTheStoredTunnel(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "ipsec.conf")
	h := ipsecTestHandler(confPath, ipsecUnwritablePath(t, "ipsec.secrets"))
	h.tunnels["t1"] = ipsecStoredTunnel("t1", "192.0.2.2")
	if err := h.generateStrongSwanConfig(); err != nil {
		t.Fatalf("write the config of the stored tunnel: %v", err)
	}

	_, err := h.NetIPsecTunnelUpdate(&cmn.IPsecTunnelMod{Name: "t1", LocalIP: "192.0.2.1", RemoteIP: "192.0.2.9", AuthMode: "psk", PSK: "second-value"})
	if err == nil {
		t.Fatalf("an update whose secrets cannot be written was accepted")
	}
	data, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read the config: %v", err)
	}
	if !strings.Contains(string(data), "    right=192.0.2.2\n") || strings.Contains(string(data), "right=192.0.2.9") {
		t.Errorf("the config after the failed update does not describe the stored tunnel (want right=192.0.2.2 and no right=192.0.2.9)")
	}
	if got := ipsecConnNames(t, confPath); !reflect.DeepEqual(got, []string{"t1"}) {
		t.Errorf("conn sections of the config after the failed update: %v, want [t1]", got)
	}
}
