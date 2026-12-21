package main

import (
	"os"
	"strconv"
	"strings"
	"sync"
)

type Resources struct {
	CPU           int
	Memory, Total uint64
}

var cpuSample struct {
	sync.Mutex
	total, idle uint64
	percent     int
}

func resources() Resources {
	cpuSample.Lock()
	defer cpuSample.Unlock()
	data, _ := os.ReadFile("/proc/stat")
	fields := strings.Fields(strings.SplitN(string(data), "\n", 2)[0])
	if len(fields) > 8 {
		var sum, idle uint64
		for i := 1; i <= 8; i++ {
			n, _ := strconv.ParseUint(fields[i], 10, 64)
			sum += n
			if i == 4 || i == 5 {
				idle += n
			}
		}
		if sum > cpuSample.total+50 {
			if cpuSample.total > 0 && idle >= cpuSample.idle {
				cpuSample.percent = max(0, 100-int(100*(idle-cpuSample.idle)/(sum-cpuSample.total)))
			}
			cpuSample.total = sum
			cpuSample.idle = idle
		}
	}
	res := Resources{CPU: cpuSample.percent}
	mem, _ := os.ReadFile("/proc/meminfo")
	for _, line := range strings.Split(string(mem), "\n") {
		p := strings.Fields(line)
		if len(p) < 2 {
			continue
		}
		n, _ := strconv.ParseUint(p[1], 10, 64)
		if p[0] == "MemTotal:" {
			res.Total = n * 1024
		}
		if p[0] == "MemAvailable:" && res.Total >= n*1024 {
			res.Memory = res.Total - n*1024
		}
	}
	return res
}
