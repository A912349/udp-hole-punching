package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"home-udp-mesh/internal/protocol"

	"golang.org/x/net/websocket"
)

// fullWSHandler mimics the real mux wiring including the invite-consuming handshake.
func fullWSHandler(s *server) websocket.Server {
	return websocket.Server{
		Handler: websocket.Handler(s.controlWS),
		Handshake: func(_ *websocket.Config, r *http.Request) error {
			if !s.networkTokenValid(r) {
				if !s.allowInviteAttempt(r.RemoteAddr) || !s.consumeInvite(r.Header.Get("X-Mesh-Invite")) {
					return http.ErrAbortHandler
				}
			}
			return nil
		},
	}
}

func createInvite(t *testing.T, s *server) string {
	t.Helper()
	admin := authRequest(http.MethodPost, "/v1/admin/invites", nil)
	admin.Header.Set("X-Mesh-Token", s.token)
	w := httptest.NewRecorder()
	s.adminInvite(w, admin)
	if w.Code != http.StatusCreated {
		t.Fatalf("invite creation status = %d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		InviteToken string `json:"invite_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.InviteToken == "" {
		t.Fatal("no invite token returned")
	}
	return out.InviteToken
}

// enroll mimics the mesh-node client: connect with ONLY the invite header,
// then push a register frame through the control websocket.
func enroll(t *testing.T, srvURL, invite string) controlFrame {
	t.Helper()
	identity, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"node_id": identity.ID, "public_key": identity.Public, "nat_type": "cone",
		"role": "auto", "endpoint": "127.0.0.1:23001", "capacity": 1,
	})
	u, _ := url.Parse("ws" + strings.TrimPrefix(srvURL, "http") + "/v1/ws")
	cfg, _ := websocket.NewConfig(u.String(), "http://"+u.Host)
	cfg.Header.Set("X-Mesh-Invite", invite)
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatalf("handshake with invite failed: %v", err)
	}
	defer ws.Close()
	if err := websocket.JSON.Send(ws, controlFrame{Method: http.MethodPost, Path: "/v1/register", Body: body}); err != nil {
		t.Fatal(err)
	}
	var out controlFrame
	if err := websocket.JSON.Receive(ws, &out); err != nil {
		t.Fatalf("register reply: %v", err)
	}
	return out
}

func TestReproEnrollWithGlobalToken(t *testing.T) {
	s := testAuthServer(t)
	s.inviteAttempts = map[string][]time.Time{}
	s.controls = map[*controlClient]string{}
	srv := httptest.NewServer(fullWSHandler(s))
	defer srv.Close()
	out := enroll(t, srv.URL, createInvite(t, s))
	if out.Status != http.StatusOK {
		t.Fatalf("enroll with global token: status=%d body=%s", out.Status, out.Error)
	}
}

func TestReproEnrollWithoutGlobalToken(t *testing.T) {
	s := testAuthServer(t)
	s.token = "" // deployment without MESH_NETWORK_TOKEN
	s.inviteAttempts = map[string][]time.Time{}
	s.controls = map[*controlClient]string{}
	srv := httptest.NewServer(fullWSHandler(s))
	defer srv.Close()
	now := time.Now().Unix()
	if _, err := s.db.Exec("INSERT INTO invites(token,created_at,expires_at) VALUES('ABC234',?,?)", now, now+60); err != nil {
		t.Fatal(err)
	}
	out := enroll(t, srv.URL, "ABC234")
	if out.Status != http.StatusOK {
		t.Fatalf("enroll without global token: status=%d body=%s", out.Status, out.Error)
	}
}

// TestRevokedNodeControlConnectionIsClosed verifies that removing a node cuts
// its live control connection immediately: the ban must bite now, not at the
// websocket's idle timeout or the node's next failed heartbeat.
func TestRevokedNodeControlConnectionIsClosed(t *testing.T) {
	s := testAuthServer(t)
	s.inviteAttempts = map[string][]time.Time{}
	s.controls = map[*controlClient]string{}
	srv := httptest.NewServer(fullWSHandler(s))
	defer srv.Close()

	identity, err := protocol.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"node_id": identity.ID, "public_key": identity.Public, "nat_type": "cone",
		"role": "auto", "endpoint": "127.0.0.1:23001", "capacity": 1,
	})
	u, _ := url.Parse("ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/ws")
	cfg, _ := websocket.NewConfig(u.String(), "http://"+u.Host)
	cfg.Header.Set("X-Mesh-Invite", createInvite(t, s))
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatalf("handshake with invite failed: %v", err)
	}
	defer ws.Close()
	if err := websocket.JSON.Send(ws, controlFrame{Method: http.MethodPost, Path: "/v1/register", Body: body}); err != nil {
		t.Fatal(err)
	}
	var reply controlFrame
	if err := websocket.JSON.Receive(ws, &reply); err != nil {
		t.Fatalf("register reply: %v", err)
	}
	if reply.Status != http.StatusOK {
		t.Fatalf("enroll status = %d: %s", reply.Status, reply.Error)
	}

	// Wait for the coordinator to bind the live connection under the node id
	// before revoking, so the revoke acts on an established connection.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.controlMu.Lock()
		bound := len(s.controls)
		s.controlMu.Unlock()
		if bound == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Remove the node the way the admin panel does.
	del := authRequest(http.MethodDelete, "/v1/admin/nodes/"+identity.ID, nil)
	del.Header.Set("X-Mesh-Token", s.token)
	del.SetPathValue("node_id", identity.ID)
	dw := httptest.NewRecorder()
	s.adminNode(dw, del)
	if dw.Code != http.StatusOK {
		t.Fatalf("admin delete status = %d, body=%s", dw.Code, dw.Body.String())
	}

	// The live connection must be dropped from the coordinator's registry.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.controlMu.Lock()
		left := len(s.controls)
		s.controlMu.Unlock()
		if left == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.controlMu.Lock()
	left := len(s.controls)
	s.controlMu.Unlock()
	if left != 0 {
		t.Fatalf("revoked node still has %d live control connection(s)", left)
	}

	// The node's own side must see the connection die. Frames already in flight
	// (the registration topology push) may still be buffered; the connection is
	// only proven dead once a read past them fails. A read timeout would mean
	// the connection is still alive, which is the failure this test guards.
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := 0; i < 8; i++ {
		var frame controlFrame
		err := websocket.JSON.Receive(ws, &frame)
		if err == nil {
			continue // a buffered frame that predates the revoke
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatal("revoked node's control connection is still alive")
		}
		return // connection closed, as required
	}
	t.Fatal("revoked node's control connection must be closed by the coordinator")
}
