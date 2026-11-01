package replay

import (
	"runtime"
	"time"

	"github.com/Yashik077/kernelwatch/internal/metrics"
)

// procSampler measures the replay process itself. /proc only exists on
// Linux; on other platforms the overhead fields stay zero so that replay
// still works.
type procSampler struct {
	inner *metrics.Sampler
}

func newSampler() *procSampler {
	if runtime.GOOS == "linux" {
		return &procSampler{inner: metrics.NewSamplerAt("/proc", 100, uint64(4096/1024))}
	}
	return &procSampler{}
}

func (p *procSampler) Take(eventsTotal, alertsTotal uint64, now time.Time) metrics.Snapshot {
	if p.inner == nil {
		return metrics.Snapshot{TsNs: now.UnixNano(), EventsTotal: eventsTotal, AlertsTotal: alertsTotal}
	}
	return p.inner.Take(eventsTotal, alertsTotal, now)
}
