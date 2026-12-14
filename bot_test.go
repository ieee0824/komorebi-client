package client

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBotDenialBeforeSend(t *testing.T) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	bot, err := BotID(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	account := strings.Repeat("a", 64)
	for _, field := range []string{"account", "bot", "locked", "version", "head", "private"} {
		t.Run(field, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Query().Get("bot") != bot || r.URL.Path != "/relay/v1/visibility/"+account {
					t.Error("unexpected request")
					w.WriteHeader(400)
					return
				}
				v := map[string]any{"account": account, "bot": bot, "head": account, "locked": field == "private", "version": 0}
				delete(v, field)
				json.NewEncoder(w).Encode(v)
			}))
			defer srv.Close()
			c, err := New(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = c.PublishBot(t.Context(), k, account, Draft{Name: "bot", Body: "private draft"}); !errors.Is(err, ErrBotDenied) {
				t.Fatal(err)
			}
		})
	}
}
