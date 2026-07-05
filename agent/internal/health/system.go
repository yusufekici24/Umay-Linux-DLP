package health

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type SystemStats struct {
	CPUUsagePct   float64 `json:"cpu_usage_pct"`
	MemTotalMB    int64   `json:"mem_total_mb"`
	MemUsedMB     int64   `json:"mem_used_mb"`
	MemFreeMB     int64   `json:"mem_free_mb"`
	DiskTotalMB   int64   `json:"disk_total_mb"`
	DiskFreeMB    int64   `json:"disk_free_mb"`
	LoadAvg1m     float64 `json:"load_avg_1m"`
	LoadAvg5m     float64 `json:"load_avg_5m"`
	LoadAvg15m    float64 `json:"load_avg_15m"`
	UptimeSeconds int64   `json:"uptime_seconds"`
}

func CollectSystem(dataDir string) SystemStats {
	var s SystemStats
	s.CPUUsagePct = sampleCPU()
	readMemory(&s)
	readDisk(dataDir, &s)
	readLoadAvg(&s)
	s.UptimeSeconds = readUptime()
	return s
}

func sampleCPU() float64 {
	snap1, err := procStatSnap()
	if err != nil {
		return 0
	}
	time.Sleep(200 * time.Millisecond)
	snap2, err := procStatSnap()
	if err != nil {
		return 0
	}
	totalDiff := float64(snap2.total - snap1.total)
	idleDiff := float64(snap2.idle - snap1.idle)
	if totalDiff <= 0 {
		return 0
	}
	usage := (1 - idleDiff/totalDiff) * 100
	if usage < 0 {
		usage = 0
	}
	return round2(usage)
}

type cpuSnap struct{ total, idle uint64 }

func procStatSnap() (cpuSnap, error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuSnap{}, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			break
		}

		var v [7]uint64
		for i := range v {
			v[i], _ = strconv.ParseUint(fields[i+1], 10, 64)
		}
		total := v[0] + v[1] + v[2] + v[3] + v[4] + v[5] + v[6]
		idle := v[3] + v[4]
		return cpuSnap{total: total, idle: idle}, nil
	}
	return cpuSnap{}, nil
}

func readMemory(s *SystemStats) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return
	}
	defer f.Close()

	m := map[string]int64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		val, _ := strconv.ParseInt(fields[1], 10, 64)
		m[key] = val
	}
	s.MemTotalMB = m["MemTotal"] / 1024
	s.MemFreeMB = m["MemAvailable"] / 1024
	s.MemUsedMB = s.MemTotalMB - s.MemFreeMB
}

func readDisk(path string, s *SystemStats) {
	if path == "" {
		path = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return
	}
	bsize := int64(st.Bsize)
	s.DiskTotalMB = (int64(st.Blocks) * bsize) / (1024 * 1024)
	s.DiskFreeMB = (int64(st.Bavail) * bsize) / (1024 * 1024)
}

func readLoadAvg(s *SystemStats) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return
	}
	s.LoadAvg1m, _ = strconv.ParseFloat(fields[0], 64)
	s.LoadAvg5m, _ = strconv.ParseFloat(fields[1], 64)
	s.LoadAvg15m, _ = strconv.ParseFloat(fields[2], 64)
}

func readUptime() int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return 0
	}
	secs, _ := strconv.ParseFloat(fields[0], 64)
	return int64(secs)
}

func round2(f float64) float64 {
	return float64(int(f*100+0.5)) / 100
}
