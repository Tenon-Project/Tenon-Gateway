package tunnel

import (
	"fmt"
	"sync"
	"testing"
)

func statsManager(n int) *Manager {
	m := NewManager(Options{})
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("node-%05d", i)
		s := &NodeSession{NodeUUID: id, RemoteAddr: "local", ConnectedAtMs: 10, ProtocolVersion: 2}
		s.lastHeartbeat.Store(22)
		s.activeStreams.Store(int32(i))
		m.sessions[id] = s
	}
	return m
}

func TestStatsFilteredNormalizedDeduplicated(t *testing.T) {
	m := statsManager(300)
	m.sessions["node-00002"].activeStreams.Store(-1)
	got := m.Stats([]string{" NODE-00299 ", "node-00002", "node-00299", "missing", ""})
	if len(got) != 2 || got[0].NodeUuid != "node-00002" || got[1].NodeUuid != "node-00299" {
		t.Fatalf("filtered/sorted stats: %v", got)
	}
	if got[0].ActiveStreams != 0 || got[1].ActiveStreams != 299 || got[1].RemoteAddr != "local" ||
		got[1].ConnectedAtMs != 10 || got[1].LastHeartbeatMs != 22 || got[1].ProtocolVersion != 2 {
		t.Fatalf("unexpected statistics: %v", got)
	}
	if len(m.Stats([]string{"unknown"})) != 0 {
		t.Fatal("unknown filter leaked sessions")
	}
	all := m.Stats(nil)
	if len(all) != 300 || all[0].NodeUuid != "node-00000" || all[299].NodeUuid != "node-00299" {
		t.Fatal("unfiltered statistics changed")
	}
}

func TestStatsConcurrentSessionWrites(t *testing.T) {
	m := statsManager(3000)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			m.mu.Lock()
			m.sessions["node-new"] = &NodeSession{NodeUUID: "node-new"}
			delete(m.sessions, "node-new")
			m.sessions["node-02999"].lastHeartbeat.Store(int64(i))
			m.mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			got := m.Stats([]string{"node-02999", "node-00000", "node-new"})
			if len(got) < 2 || got[0].NodeUuid != "node-00000" || got[1].NodeUuid != "node-02999" {
				t.Error("filtered result inconsistent during writes")
				return
			}
		}
	}()
	wg.Wait()
}

func BenchmarkStatsFiltered(b *testing.B) {
	for _, n := range []int{300, 3000, 10000} {
		b.Run(fmt.Sprintf("online=%d", n), func(b *testing.B) {
			m := statsManager(n)
			filter := []string{" NODE-00000 ", fmt.Sprintf("node-%05d", n-1), "missing"}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got := m.Stats(filter); len(got) != 2 {
					b.Fatal("wrong filtered count")
				}
			}
		})
	}
}
