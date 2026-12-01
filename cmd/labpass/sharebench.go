package main

// Live asymmetric benchmark for the Analitik page: the same internal/sharebench code as
// cmd/bench, with fewer runs. One run at a time for the whole server (benchmark_runs has a
// unique index on state='running'), so repeated clicks can't keep the CPU busy.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"math"
	"net/http"
	"slices"
	"time"

	"labpass/internal/sharebench"
)

const (
	liveRuns = 3 // shortcut: 3 timed runs keep a live run under ~10 s; report numbers come from cmd/bench
	// Windows' clock can't time one fast call (it reads 0 ns), so short calls are repeated until
	// a timed run lasts at least this long.
	liveMinRun = 20 * time.Millisecond
	liveStale  = 120 // seconds without a heartbeat before a "running" row counts as dead
)

type liveRow struct {
	Scheme, Op            string
	MedianMS, CV          float64
	TokenChars, PublicKey int
}

// timeOp returns the median milliseconds per call and the coefficient of variation (%).
// The calibration loop doubles as the warm-up.
func timeOp(fn func() error, runs int) (float64, float64, error) {
	inner := 1
	for {
		start := time.Now()
		for range inner {
			if err := fn(); err != nil {
				return 0, 0, err
			}
		}
		if time.Since(start) >= liveMinRun {
			break
		}
		inner *= 2
	}
	times := make([]float64, runs)
	for i := range times {
		start := time.Now()
		for range inner {
			if err := fn(); err != nil {
				return 0, 0, err
			}
		}
		times[i] = float64(time.Since(start)) / float64(time.Millisecond) / float64(inner)
	}
	var mean, variance float64
	for _, t := range times {
		mean += t / float64(runs)
	}
	for _, t := range times {
		variance += (t - mean) * (t - mean)
	}
	slices.Sort(times)
	cv := 0.0
	if runs > 1 && mean > 0 {
		cv = math.Sqrt(variance/float64(runs-1)) / mean * 100
	}
	return times[runs/2], cv, nil
}

func liveAsym(runs int, progress func(percent int)) ([]liveRow, error) {
	var rows []liveRow
	steps := len(sharebench.Schemes) * len(sharebench.Ops)
	for _, sc := range sharebench.Schemes {
		pub, priv, token, err := sc.Setup()
		if err != nil {
			return nil, err
		}
		for _, op := range sharebench.Ops {
			median, cv, err := timeOp(sc.Op(op, pub, priv, token), runs)
			if err != nil {
				return nil, err
			}
			rows = append(rows, liveRow{sc.Name, op, median, cv, len(token), len(pub)})
			progress(len(rows) * 100 / steps)
		}
	}
	return rows, nil
}

func (s *server) asymStart(w http.ResponseWriter, r *http.Request, u identity) error {
	now := time.Now().Format(time.DateTime)
	var id int64
	err := s.transaction(func(tx *sql.Tx) error {
		// A run whose server stopped mid-way never finishes; free the slot after liveStale.
		if _, err := tx.Exec("UPDATE benchmark_runs SET state='failed',finished=? WHERE state='running' AND heartbeat<unixepoch()-?", now, liveStale); err != nil {
			return err
		}
		var running int
		if err := tx.QueryRow("SELECT COUNT(*) FROM benchmark_runs WHERE state='running'").Scan(&running); err != nil {
			return err
		}
		if running > 0 {
			return problem{409, "Benchmark sedang berjalan. Tunggu sampai selesai."}
		}
		res, err := tx.Exec("INSERT INTO benchmark_runs(mode,started,state) VALUES('asym-live',?,'running')", now)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return err
	}
	go s.runAsym(id)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	return json.NewEncoder(w).Encode(map[string]int64{"id": id})
}

func (s *server) runAsym(id int64) {
	state, result := "failed", ""
	defer func() {
		if p := recover(); p != nil {
			log.Printf("asym benchmark %d: %v", id, p)
		}
		if _, err := s.db.Exec("UPDATE benchmark_runs SET state=?,result=?,progress=100,finished=?,heartbeat=unixepoch() WHERE id=?", state, result, time.Now().Format(time.DateTime), id); err != nil {
			log.Printf("asym benchmark %d: %v", id, err)
		}
	}()
	rows, err := liveAsym(liveRuns, func(p int) {
		_, _ = s.db.Exec("UPDATE benchmark_runs SET progress=?,heartbeat=unixepoch() WHERE id=?", p, id)
	})
	if err != nil {
		log.Printf("asym benchmark %d: %v", id, err)
		return
	}
	raw, err := json.Marshal(rows)
	if err == nil {
		state, result = "done", string(raw)
	}
}

// asymStatus returns the latest live run (shared by all users: it holds no personal data).
func (s *server) asymStatus(w http.ResponseWriter, r *http.Request, u identity) error {
	var run struct {
		State, Started string
		Finished       *string
		Progress       int
		Runs           int
		Result         json.RawMessage
	}
	var result sql.NullString
	err := s.db.QueryRow("SELECT state,started,finished,progress,result FROM benchmark_runs WHERE mode='asym-live' ORDER BY id DESC LIMIT 1").Scan(&run.State, &run.Started, &run.Finished, &run.Progress, &result)
	if errors.Is(err, sql.ErrNoRows) {
		run.State = "none"
	} else if err != nil {
		return err
	}
	if result.Valid && result.String != "" {
		run.Result = json.RawMessage(result.String)
	}
	run.Runs = liveRuns
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(run)
}
