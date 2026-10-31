// Package metrics contains the overhead and detection accuracy metrics of
// KernelWatch.
package metrics

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Snapshot describes the overhead of the collector at one point in time.
type Snapshot struct {
	TsNs         int64   `json:"ts_ns"`
	EventsTotal  uint64  `json:"events_total"`
	AlertsTotal  uint64  `json:"alerts_total,omitempty"`
	EventsPerSec float64 `json:"events_per_sec"`
	CPUPercent   float64 `json:"cpu_percent"`
	RSSKB        uint64  `json:"rss_kb"`
	DecodeErrors uint64  `json:"decode_errors,omitempty"`
}

// Sampler measures the resource usage of the current process (the collector
// itself) from /proc/self/stat and /proc/self/statm.
type Sampler struct {
	procRoot string
	clkTck   float64
	pageKB   uint64

	startWall time.Time
	startCPU  float64

	lastWall   time.Time
	lastCPU    float64
	lastEvents uint64
	lastAlerts uint64
	haveLast   bool
}

// NewSampler creates a sampler that reads the real /proc of this process.
func NewSampler() *Sampler {
	return NewSamplerAt("/proc", 100, uint64(os.Getpagesize()/1024))
}

// NewSamplerAt creates a sampler for another proc root, clock tick rate
// (USER_HZ, normally 100) and page size in KiB. Tests use this to feed fake
// proc files.
func NewSamplerAt(procRoot string, clkTck float64, pageKB uint64) *Sampler {
	if clkTck <= 0 {
		clkTck = 100
	}
	if pageKB == 0 {
		pageKB = 4
	}
	s := &Sampler{procRoot: procRoot, clkTck: clkTck, pageKB: pageKB, startWall: time.Now()}
	if cpu, err := s.cpuSeconds(); err == nil {
		s.startCPU = cpu
	}
	return s
}

// cpuSeconds returns utime+stime of /proc/self/stat in seconds.
func (s *Sampler) cpuSeconds() (float64, error) {
	data, err := os.ReadFile(filepath.Join(s.procRoot, "self", "stat"))
	if err != nil {
		return 0, err
	}
	// The comm field is in parentheses and may contain spaces; fields after
	// the last ')' start at field 3 (state). utime is field 14, stime 15.
	line := string(data)
	end := strings.LastIndexByte(line, ')')
	if end < 0 || end+2 >= len(line) {
		return 0, fmt.Errorf("metrics: malformed stat line")
	}
	fields := strings.Fields(line[end+2:])
	if len(fields) < 13 {
		return 0, fmt.Errorf("metrics: stat line has only %d fields", len(fields)+2)
	}
	utime, err := strconv.ParseFloat(fields[11], 64)
	if err != nil {
		return 0, fmt.Errorf("metrics: utime: %w", err)
	}
	stime, err := strconv.ParseFloat(fields[12], 64)
	if err != nil {
		return 0, fmt.Errorf("metrics: stime: %w", err)
	}
	return (utime + stime) / s.clkTck, nil
}

// rssKB returns the resident set size of the process in KiB.
func (s *Sampler) rssKB() (uint64, error) {
	f, err := os.Open(filepath.Join(s.procRoot, "self", "statm"))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, fmt.Errorf("metrics: empty statm: %w", sc.Err())
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 2 {
		return 0, fmt.Errorf("metrics: statm has only %d fields", len(fields))
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("metrics: statm resident: %w", err)
	}
	return pages * s.pageKB, nil
}

// Take returns a snapshot of the collector overhead. CPUPercent and
// EventsPerSec are computed over the interval since the previous Take call
// (or since sampler creation for the first call).
func (s *Sampler) Take(eventsTotal, alertsTotal uint64, now time.Time) Snapshot {
	snap := Snapshot{
		TsNs:        now.UnixNano(),
		EventsTotal: eventsTotal,
		AlertsTotal: alertsTotal,
	}
	cpuNow, err := s.cpuSeconds()
	if err == nil {
		snap.CPUPercent = cpuPercent(s, cpuNow, now)
	}
	if rss, err := s.rssKB(); err == nil {
		snap.RSSKB = rss
	}

	if s.haveLast && now.After(s.lastWall) {
		dt := now.Sub(s.lastWall).Seconds()
		snap.EventsPerSec = float64(eventsTotal-s.lastEvents) / dt
	} else if !s.haveLast && now.After(s.startWall) {
		snap.EventsPerSec = float64(eventsTotal) / now.Sub(s.startWall).Seconds()
	}

	s.lastWall = now
	s.lastEvents = eventsTotal
	s.lastAlerts = alertsTotal
	if err == nil {
		s.lastCPU = cpuNow
	}
	s.haveLast = true
	return snap
}

func cpuPercent(s *Sampler, cpuNow float64, now time.Time) float64 {
	var baseWall time.Time
	var baseCPU float64
	if s.haveLast {
		baseWall, baseCPU = s.lastWall, s.lastCPU
	} else {
		baseWall, baseCPU = s.startWall, s.startCPU
	}
	dt := now.Sub(baseWall).Seconds()
	if dt <= 0 {
		return 0
	}
	pct := (cpuNow - baseCPU) / dt * 100
	if pct < 0 {
		return 0
	}
	return round2(pct)
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

// FormatSnapshot renders a snapshot as a single log line.
func FormatSnapshot(s Snapshot) string {
	return fmt.Sprintf("events=%d (%.1f/s) alerts=%d cpu=%.2f%% rss=%d kB decode_errors=%d",
		s.EventsTotal, s.EventsPerSec, s.AlertsTotal, s.CPUPercent, s.RSSKB, s.DecodeErrors)
}
