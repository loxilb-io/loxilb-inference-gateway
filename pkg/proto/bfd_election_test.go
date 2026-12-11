// Copyright (c) 2026 LoxiLB Authors
// SPDX-License-Identifier: Apache-2.0

package bfd

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/loxilb-io/loxilb/common"
)

var electionTableFile = flag.String("ha-election-table", "", "write the checked election decision table as TSV")

func TestElectionTable(t *testing.T) {
	ranks := []uint32{0, 1, 2, 3, 4, 5, 6, ^uint32(0)}
	states := []struct {
		state electionState
		name  string
	}{
		{electionWaiting, "admin_down"},
		{electionWaiting, "down"},
		{electionWaiting, "init"},
		{electionUp, "up"},
		{electionPeerLost, "peer_lost"},
		{electionStartExpired, "start_expired"},
		{electionStartWithoutBFD, "start_without_bfd"},
	}
	const (
		backup = common.CIBackupStateString
		master = common.CIMasterStateString
	)
	reasons := map[byte]electionDecision{
		'B': {backup, "waiting_for_peer"}, 'M': {master, "waiting_for_peer"},
		'W': {master, "peer_withdrawn"}, 'E': {backup, "equal_rank"},
		'L': {backup, "legacy_peer"}, 'P': {master, "preferred_rank"},
		'R': {backup, "peer_preferred"}, 'I': {backup, "invalid_local_rank"},
		'X': {backup, "ineligible"}, 'S': {backup, "shutdown_withdrawal"},
		'T': {master, "peer_timeout"}, 'A': {master, "active_alone"}, 'N': {master, "active_without_bfd"},
	}
	// UP table columns are unknown, withdrawn, backup-low, backup-high,
	// master-low, master-high, legacy-min, legacy-max.
	up := []string{
		"IIIIIIII",
		"XXXXXXXX",
		"BWERRRLL",
		"BWPERRLL",
		"MWPPERLL",
		"MWPPPELL",
		"IIIIIIII",
		"IIIIIIII",
	}
	var report strings.Builder
	report.WriteString("local_rank\tremote_rank\tbfd_state\tlocal_eligible\tshutting_down\trole\treason\n")
	for li, local := range ranks {
		for ri, remote := range ranks {
			for _, s := range states {
				for _, eligible := range []bool{false, true} {
					for _, shutdown := range []bool{false, true} {
						code := "IXBBMMII"[li]
						switch {
						case shutdown:
							code = 'S'
						case !eligible:
							code = 'X'
						case s.state == electionUp:
							code = up[li][ri]
						case code == 'B' || code == 'M':
							switch s.state {
							case electionPeerLost:
								code = 'T'
							case electionStartExpired:
								code = 'A'
							case electionStartWithoutBFD:
								code = 'N'
							}
						}
						want := reasons[code]
						got := elect(local, remote, s.state, eligible, shutdown)
						if got != want {
							t.Errorf("elect(%d,%d,%s,%t,%t)=%+v, want %+v", local, remote, s.name, eligible, shutdown, got, want)
						}
						fmt.Fprintf(&report, "%d\t%d\t%s\t%t\t%t\t%s\t%s\n", local, remote, s.name, eligible, shutdown, got.role, got.reason)
					}
				}
			}
		}
	}
	if *electionTableFile != "" && !t.Failed() {
		if err := os.WriteFile(*electionTableFile, []byte(report.String()), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

type electionRecorder struct {
	roles []string
}

func (n *electionRecorder) BFDSessionNotify(_, _, role string) {
	n.roles = append(n.roles, role)
}

func TestElectionReceiveAndTimeoutOrder(t *testing.T) {
	for _, tc := range []struct {
		name         string
		timeoutFirst bool
		want         string
	}{
		{"receive before timeout", false, ""},
		{"timeout before receive", true, "MASTER,BACKUP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			n := &electionRecorder{}
			b := &bfdSession{
				pairElection: true, backupRank: lowBackupRank, MyDisc: lowBackupRank,
				RemDisc: highMasterRank, State: BFDUp, CiState: common.CIBackupStateString,
				LastRxTS: now.Add(-time.Second), openAt: now.Add(-time.Minute), TimeOut: 100,
				ReqMinRxInt: 100, MyMulti: 3, Notify: n, Fin: make(chan bool), ops: make(chan struct{}, 1),
			}
			raw := &WireRaw{State: BFDUp, Multi: 3, Disc: highMasterRank, DesMinTxInt: 100}
			if tc.timeoutFirst {
				b.checkSessTimeoutAt(now)
			}
			for range 32 {
				b.RunSessionSM(raw)
			}
			b.checkSessTimeoutAt(now)
			if got := strings.Join(n.roles, ","); got != tc.want {
				t.Fatalf("role transitions %q, want %q", got, tc.want)
			}
		})
	}
}

func TestElectionLoneStartUsesOpenGate(t *testing.T) {
	now := time.Now()
	gate := make(chan struct{})
	n := &electionRecorder{}
	b := &bfdSession{
		pairElection: true, backupRank: lowBackupRank, MyDisc: lowBackupRank,
		State: BFDDown, StartGate: gate, openAt: now,
		startExpired: func() bool { return true }, MyMulti: 3, ReqMinRxInt: 100000,
		Notify: n, Fin: make(chan bool), ops: make(chan struct{}, 1),
	}
	b.checkSessTimeoutAt(now)
	if len(n.roles) != 0 {
		t.Fatalf("elected before gate: %v", n.roles)
	}
	close(gate)
	b.checkSessTimeoutAt(now)
	if got := strings.Join(n.roles, ","); got != "MASTER" {
		t.Fatalf("lone start role: %q", got)
	}
}

type blockingElectionRecorder struct {
	entered chan struct{}
	release chan struct{}
	roles   []string
}

func (n *blockingElectionRecorder) BFDSessionNotify(_, _, role string) {
	n.roles = append(n.roles, role)
	if len(n.roles) == 1 {
		close(n.entered)
		<-n.release
	}
}

func TestElectionSerializesReceiveBehindTimeoutNotification(t *testing.T) {
	now := time.Now()
	n := &blockingElectionRecorder{entered: make(chan struct{}), release: make(chan struct{})}
	b := &bfdSession{
		pairElection: true, backupRank: lowBackupRank, MyDisc: lowBackupRank,
		RemDisc: highMasterRank, State: BFDUp, CiState: common.CIBackupStateString,
		LastRxTS: now.Add(-time.Second), openAt: now.Add(-time.Minute), TimeOut: 100,
		ReqMinRxInt: 100, MyMulti: 3, Notify: n, Fin: make(chan bool), ops: make(chan struct{}, 1),
	}
	timeoutDone, receiveDone := make(chan struct{}), make(chan struct{})
	go func() { b.checkSessTimeoutAt(now); close(timeoutDone) }()
	<-n.entered
	go func() {
		b.RunSessionSM(&WireRaw{State: BFDUp, Multi: 3, Disc: highMasterRank, DesMinTxInt: 100})
		close(receiveDone)
	}()
	close(n.release)
	<-timeoutDone
	<-receiveDone
	if got := strings.Join(n.roles, ","); got != "MASTER,BACKUP" {
		t.Fatalf("role transitions %q, want MASTER,BACKUP", got)
	}
}

func TestElectionDoesNotPromoteOnXSyncFailureWithRecentBFD(t *testing.T) {
	now := time.Now()
	n := &electionRecorder{}
	b := &bfdSession{
		pairElection: true, backupRank: lowBackupRank, MyDisc: lowBackupRank,
		State: BFDDown, openAt: now, LastRxTS: now.Add(-50 * time.Millisecond),
		startExpired: func() bool { return true }, MyMulti: 3, ReqMinRxInt: 100000,
		Notify: n, Fin: make(chan bool), ops: make(chan struct{}, 1),
	}
	b.checkSessTimeoutAt(now)
	if len(n.roles) != 0 {
		t.Fatalf("XSync-only failure changed the role: %v", n.roles)
	}
}

func TestPairWithdrawalAndSimultaneousRecovery(t *testing.T) {
	now := time.Now()
	lowState, highState := PairWithdrawn, PairWithdrawn
	makeSession := func(rank uint32, state *PairState) *bfdSession {
		return &bfdSession{
			pairElection: true, pairState: func() PairState { return *state },
			backupRank: rank, MyDisc: rank, CiState: common.CIBackupStateString,
			State: BFDUp, LastRxTS: now, openAt: now, TimeOut: 100,
			MyMulti: 3, ReqMinRxInt: 100, Fin: make(chan bool), ops: make(chan struct{}, 1),
		}
	}
	low := makeSession(lowBackupRank, &lowState)
	high := makeSession(highBackupRank, &highState)
	feed := func(s *bfdSession, r, ack uint32) {
		for range 4 {
			s.RunSessionSM(&WireRaw{Disc: r, RDisc: ack, State: BFDUp, Multi: 3, DesMinTxInt: 100})
		}
	}
	feed(low, withdrawnRank, withdrawnRank)
	feed(high, withdrawnRank, withdrawnRank)
	low.checkSessTimeoutAt(now.Add(time.Second))
	high.checkSessTimeoutAt(now.Add(time.Second))
	if low.MyDisc != withdrawnRank || high.MyDisc != withdrawnRank {
		t.Fatalf("ineligible peers changed their rank: %d/%d", low.MyDisc, high.MyDisc)
	}
	lowState, highState = PairEligible, PairEligible
	feed(low, withdrawnRank, withdrawnRank)
	feed(high, withdrawnRank, withdrawnRank)
	if low.MyDisc != lowBackupRank || high.MyDisc != highBackupRank {
		t.Fatalf("rejoining peers did not stay candidates: %d/%d", low.MyDisc, high.MyDisc)
	}
	feed(low, high.MyDisc, low.MyDisc)
	feed(high, low.MyDisc, high.MyDisc)
	feed(low, high.MyDisc, low.MyDisc)
	if low.CiState != common.CIBackupStateString || high.CiState != common.CIMasterStateString {
		t.Fatalf("peers did not converge: %s/%s", low.CiState, high.CiState)
	}
	highState = PairWithdrawn
	feed(high, low.MyDisc, high.MyDisc)
	feed(low, high.MyDisc, low.MyDisc)
	if low.CiState != common.CIMasterStateString || high.MyDisc != withdrawnRank {
		t.Fatalf("withdrawal failed: %s/%d", low.CiState, high.MyDisc)
	}
}

type reclaimRecorder struct {
	roles    []string
	reclaims int
}

func (n *reclaimRecorder) BFDSessionNotify(_, _, role string) {
	n.roles = append(n.roles, role)
}

func (n *reclaimRecorder) BFDSessionReclaimNotify(_, _ string) {
	n.reclaims++
}

// A MASTER that keeps its role through an interval in which the peer may have
// taken over asks for its VIPs to be announced again once, when the peer is
// heard below master rank. A node that yields never asks.
func TestElectionMasterReclaimsVIPsAfterPeerYields(t *testing.T) {
	type step struct {
		lost  bool
		state SessionState
		rank  uint32
	}
	lost := step{lost: true}
	master, backup := common.CIMasterStateString, common.CIBackupStateString
	for _, tc := range []struct {
		name       string
		role       string
		backupRank uint32
		myRank     uint32
		peerRank   uint32
		steps      []step
		roles      string
		reclaims   int
	}{
		{"partition healed, the peer that took over yields", master, highBackupRank, highMasterRank, lowBackupRank,
			[]step{lost, {false, BFDDown, lowMasterRank}, {false, BFDInit, lowMasterRank}, {false, BFDUp, lowMasterRank},
				{false, BFDUp, lowBackupRank}, {false, BFDUp, lowBackupRank}}, "", 1},
		{"peer heard at a master rank, then yields", master, highBackupRank, highMasterRank, lowBackupRank,
			[]step{{false, BFDUp, lowMasterRank}, {false, BFDUp, lowBackupRank}, {false, BFDUp, lowBackupRank}}, "", 1},
		{"peer withdraws after holding a master rank", master, highBackupRank, highMasterRank, lowBackupRank,
			[]step{{false, BFDUp, lowMasterRank}, {false, BFDUp, withdrawnRank}}, "", 1},
		{"peer silent, then heard as a backup", master, highBackupRank, highMasterRank, lowBackupRank,
			[]step{lost, {false, BFDDown, lowBackupRank}, {false, BFDInit, lowBackupRank}, {false, BFDUp, lowBackupRank}}, "", 1},
		{"steady pair", master, highBackupRank, highMasterRank, lowBackupRank,
			[]step{{false, BFDUp, lowBackupRank}, {false, BFDUp, lowBackupRank}}, "", 0},
		{"take-over without hearing the peer", backup, highBackupRank, highBackupRank, highMasterRank,
			[]step{lost, {false, BFDDown, lowBackupRank}, {false, BFDInit, lowBackupRank}, {false, BFDUp, lowBackupRank},
				{false, BFDUp, lowBackupRank}}, "MASTER", 1},
		{"take-over after hearing the peer withdraw", backup, highBackupRank, highBackupRank, highMasterRank,
			[]step{{false, BFDUp, withdrawnRank}, {false, BFDUp, lowBackupRank}}, "MASTER", 0},
		{"the node that yields", master, lowBackupRank, lowMasterRank, lowBackupRank,
			[]step{lost, {false, BFDDown, highMasterRank}, {false, BFDInit, highMasterRank}, {false, BFDUp, highMasterRank},
				{false, BFDUp, highMasterRank}}, "BACKUP", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &reclaimRecorder{}
			b := &bfdSession{
				pairElection: true, backupRank: tc.backupRank, MyDisc: tc.myRank, RemDisc: tc.peerRank,
				State: BFDUp, CiState: tc.role, LastRxTS: time.Now(), openAt: time.Now().Add(-time.Minute),
				TimeOut: 100, ReqMinRxInt: 100, MyMulti: 3, Notify: n, Fin: make(chan bool), ops: make(chan struct{}, 1),
			}
			for _, s := range tc.steps {
				if s.lost {
					b.checkSessTimeoutAt(time.Now().Add(time.Second))
					continue
				}
				b.RunSessionSM(&WireRaw{State: s.state, Multi: 3, Disc: s.rank, RDisc: b.MyDisc, DesMinTxInt: 100})
			}
			if got := strings.Join(n.roles, ","); got != tc.roles || n.reclaims != tc.reclaims {
				t.Fatalf("roles %q reclaims %d, want %q and %d", got, n.reclaims, tc.roles, tc.reclaims)
			}
		})
	}
}
