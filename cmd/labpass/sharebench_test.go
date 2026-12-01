package main

import (
	"encoding/json"
	"net/url"
	"testing"
	"time"
)

func TestLiveAsymBenchmark(t *testing.T) {
	s := fixture(t)
	s.client(t).get("/analytics/asym", 303)
	owner := s.client(t)
	owner.login("legacy.student", oldPass, 303)
	var status struct {
		State  string
		Result []liveRow
	}
	check(t, json.Unmarshal(owner.get("/analytics/asym", 200), &status))
	if status.State != "none" {
		t.Fatal(status.State)
	}
	owner.post("/analytics", "/analytics/asym", url.Values{}, 202)
	owner.post("/analytics", "/analytics/asym", url.Values{}, 409) // one run at a time
	deadline := time.Now().Add(2 * time.Minute)
	for status.State != "done" {
		if status.State == "failed" || time.Now().After(deadline) {
			t.Fatal("live run did not finish:", status.State)
		}
		time.Sleep(200 * time.Millisecond)
		check(t, json.Unmarshal(owner.get("/analytics/asym", 200), &status))
	}
	if len(status.Result) != 12 {
		t.Fatal(status.Result)
	}
	for _, r := range status.Result {
		if r.MedianMS <= 0 || r.Scheme == "RSA-3072" && r.TokenChars != 550 || r.Scheme == "X25519" && r.TokenChars != 144 {
			t.Fatal(r)
		}
	}
	// Free again after the run.
	owner.post("/analytics", "/analytics/asym", url.Values{}, 202)
	for status.State = "running"; status.State == "running"; {
		time.Sleep(200 * time.Millisecond)
		check(t, json.Unmarshal(owner.get("/analytics/asym", 200), &status))
	}
}

func TestStaleAsymRunIsFreed(t *testing.T) {
	s := fixture(t)
	owner := s.client(t)
	owner.login("legacy.student", oldPass, 303)
	_, err := s.db.Exec("INSERT INTO benchmark_runs(mode,started,state,heartbeat) VALUES('asym-live','2026-01-01 00:00:00','running',unixepoch()-?)", liveStale+1)
	check(t, err)
	owner.post("/analytics", "/analytics/asym", url.Values{}, 202)
	var stale string
	check(t, s.db.QueryRow("SELECT state FROM benchmark_runs ORDER BY id LIMIT 1").Scan(&stale))
	if stale != "failed" {
		t.Fatal(stale)
	}
	for state := "running"; state == "running"; {
		time.Sleep(200 * time.Millisecond)
		check(t, s.db.QueryRow("SELECT state FROM benchmark_runs ORDER BY id DESC LIMIT 1").Scan(&state))
	}
}
