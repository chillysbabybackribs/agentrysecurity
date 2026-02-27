package api

import "sync"

type EventBus struct {
	mu          sync.RWMutex
	subscribers map[chan []byte]struct{}
}

func NewBus() *EventBus {
	return &EventBus{subscribers: make(map[chan []byte]struct{})}
}

func (b *EventBus) Subscribe() chan []byte {
	ch := make(chan []byte, 64)
	b.mu.Lock()
	b.subscribers[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *EventBus) Unsubscribe(ch chan []byte) {
	b.mu.Lock()
	delete(b.subscribers, ch)
	b.mu.Unlock()
}

func (b *EventBus) publish(data []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.subscribers {
		select {
		case ch <- data:
		default:
		}
	}
}
