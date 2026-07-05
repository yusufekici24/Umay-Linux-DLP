package perf

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
)

type Level int32

const (
	LevelFull    Level = 0
	LevelReduced Level = 1
	LevelMinimal Level = 2
)

type ThrottleConfig struct {
	FullThreshold    float64
	ReducedThreshold float64
	CheckInterval    time.Duration
}

func DefaultThrottleConfig() ThrottleConfig {
	return ThrottleConfig{
		FullThreshold:    40.0,
		ReducedThreshold: 70.0,
		CheckInterval:    10 * time.Second,
	}
}

type Controller struct {
	cfg    ThrottleConfig
	level  atomic.Int32
	stopCh chan struct{}
}

func New(cfg ThrottleConfig) *Controller {
	c := &Controller{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
	c.level.Store(int32(LevelFull))
	return c
}

func (c *Controller) Start() {
	go c.monitorLoop()
	log.Info().
		Float64("full_threshold", c.cfg.FullThreshold).
		Float64("reduced_threshold", c.cfg.ReducedThreshold).
		Msg("performans kontrolörü başlatıldı")
}

func (c *Controller) Stop() {
	close(c.stopCh)
}

func (c *Controller) CurrentLevel() Level {
	return Level(c.level.Load())
}

func (c *Controller) ScanDelay() time.Duration {
	switch c.CurrentLevel() {
	case LevelFull:
		return 50 * time.Millisecond
	case LevelReduced:
		return 200 * time.Millisecond
	case LevelMinimal:
		return 1 * time.Second
	default:
		return 100 * time.Millisecond
	}
}

func (c *Controller) IsFull() bool { return c.CurrentLevel() == LevelFull }

func (c *Controller) IsEnabled(requiredLevel Level) bool {
	return c.CurrentLevel() <= requiredLevel
}

func (c *Controller) monitorLoop() {
	ticker := time.NewTicker(c.cfg.CheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			cpu, err := systemCPUPercent()
			if err != nil {
				continue
			}

			oldLevel := c.CurrentLevel()
			var newLevel Level

			switch {
			case cpu < c.cfg.FullThreshold:
				newLevel = LevelFull
			case cpu < c.cfg.ReducedThreshold:
				newLevel = LevelReduced
			default:
				newLevel = LevelMinimal
			}

			if newLevel != oldLevel {
				c.level.Store(int32(newLevel))
				log.Debug().
					Float64("cpu_pct", cpu).
					Int("old_level", int(oldLevel)).
					Int("new_level", int(newLevel)).
					Msg("izleme seviyesi değiştirildi")
			}
		}
	}
}

func systemCPUPercent() (float64, error) {
	read := func() (idle, total uint64, err error) {
		f, err := os.Open("/proc/stat")
		if err != nil {
			return
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.HasPrefix(line, "cpu ") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 8 {
				break
			}
			vals := make([]uint64, len(fields)-1)
			for i, f := range fields[1:] {
				vals[i], _ = strconv.ParseUint(f, 10, 64)
			}

			idle = vals[3] + vals[4]
			for _, v := range vals {
				total += v
			}
			return
		}
		err = fmt.Errorf("/proc/stat cpu satırı bulunamadı")
		return
	}

	idle1, total1, err := read()
	if err != nil {
		return 0, err
	}
	time.Sleep(200 * time.Millisecond)
	idle2, total2, err := read()
	if err != nil {
		return 0, err
	}

	idleDiff := float64(idle2 - idle1)
	totalDiff := float64(total2 - total1)
	if totalDiff == 0 {
		return 0, nil
	}

	_ = runtime.NumCPU()
	return 100.0 * (1.0 - idleDiff/totalDiff), nil
}
