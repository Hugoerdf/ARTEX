package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestSharedBrowserConcurrentDispatch hammers the event-dispatch paths
// (publish/broadcastStatus from onEvent goroutines) against concurrent
// Subscribe/cancel, Status and tab events. Under -race this reproduces
// the CI data race on the subscriber/page maps if dispatch ever touches
// them without synchronization.
func TestSharedBrowserConcurrentDispatch(t *testing.T) {
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				ch, cancel := b.Subscribe()
				drain := make(chan struct{})
				go func() {
					defer close(drain)
					for {
						select {
						case <-ch:
						case <-time.After(50 * time.Millisecond):
							return
						}
					}
				}()
				defer func() { <-drain }()
				b.publish([]byte(`{"type":"status"}`))
				b.broadcastStatus()
				_ = b.Status()
				params, _ := json.Marshal(map[string]any{"targetInfo": map[string]any{
					"targetId": fmt.Sprintf("t-%d", g%3), "type": "page",
					"title": "x", "url": fmt.Sprintf("https://example.test/%d", i),
				}})
				b.onEvent("Target.targetInfoChanged", "", params)
				cancel()
			}
		}(g)
	}
	wg.Wait()
}

// TestSharedBrowserWaitExited: no process launched means already exited;
// a live exited channel is honoured without reading ProcessState.
func TestSharedBrowserWaitExited(t *testing.T) {
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{})
	if !b.waitExited(time.Second) {
		t.Fatal("no browser launched: waitExited should report exited")
	}
	exited := make(chan struct{})
	b.mu.Lock()
	b.exited = exited
	b.mu.Unlock()
	if b.waitExited(10 * time.Millisecond) {
		t.Fatal("open exited channel: waitExited should time out")
	}
	close(exited)
	if !b.waitExited(time.Second) {
		t.Fatal("closed exited channel: waitExited should report exited")
	}
}
