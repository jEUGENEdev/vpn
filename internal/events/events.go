package events

import (
	"fmt"
	"hash/maphash"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
)

const (
	// Retention bounds the local history, independently of notification cooldowns.
	Retention = 30 * time.Minute
	maxEvents = 100
	maxKeys   = 4096
)

type Event struct {
	ID      string                 `json:"id"`
	Kind    string                 `json:"kind"`
	Title   string                 `json:"title"`
	Message string                 `json:"message"`
	Target  string                 `json:"target,omitempty"`
	At      time.Time              `json:"at"`
	Source  *model.ApplicationInfo `json:"source,omitempty"`
}
type Center struct {
	mu sync.Mutex
	// Per-session fingerprints suffice for throttling. A collision can only
	// affect notifications, never change routing or grant permission.
	seed             maphash.Seed
	cooldowns        map[uint64]time.Time
	items            []Event
	outageUntil      time.Time
	next             uint64
	globalSuggestion time.Time
	failures         map[uint64]time.Time
}

func New() *Center {
	return &Center{seed: maphash.MakeSeed(), cooldowns: map[uint64]time.Time{}, failures: map[uint64]time.Time{}}
}

// Reset drops session history without reusing IDs already seen by native clients.
func (c *Center) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = nil
	c.seed = maphash.MakeSeed()
	clear(c.cooldowns)
	clear(c.failures)
	c.outageUntil = time.Time{}
	c.globalSuggestion = time.Time{}
}

// ForgetOutage expires an unconfirmed failure silently.
func (c *Center) ForgetOutage() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.outageUntil = time.Time{}
}

func (c *Center) Prune(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)
}

func (c *Center) pruneLocked(now time.Time) {
	c.items = slices.DeleteFunc(c.items, func(e Event) bool { return now.Sub(e.At) >= Retention })
	expired := func(_ uint64, until time.Time) bool { return !now.Before(until) }
	maps.DeleteFunc(c.cooldowns, expired)
	maps.DeleteFunc(c.failures, expired)
	if !now.Before(c.outageUntil) {
		c.outageUntil = time.Time{}
	}
	if now.Sub(c.globalSuggestion) >= 5*time.Minute {
		c.globalSuggestion = time.Time{}
	}
}

func (c *Center) add(now time.Time, kind, key, title, msg, target string, source model.ApplicationInfo, cooldown time.Duration) bool {
	id := maphash.String(c.seed, key)
	if now.Before(c.cooldowns[id]) {
		return false
	}
	c.pruneLocked(now)
	if len(c.cooldowns) >= maxKeys {
		return false
	}
	c.cooldowns[id] = now.Add(cooldown)
	c.next++
	event := Event{ID: fmt.Sprint(c.next), Kind: kind, Title: title, Target: target, At: now}
	// Only the authenticated activity view receives the structured context.
	if target != "" && source.ID != "" && source.Name != "" && source.Path != "" {
		event.Source = &source
	}
	event.Message = msg
	c.items = append(c.items, event)
	if len(c.items) > maxEvents {
		c.items = slices.Delete(c.items, 0, len(c.items)-maxEvents)
	}
	return true
}
func (c *Center) Outage(now time.Time, message string) {
	c.ConnectionOutage(now, message, "", model.ApplicationInfo{})
}
func (c *Center) ConnectionOutage(now time.Time, message, target string, source model.ApplicationInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.outageUntil = now.Add(Retention)
	title := "VPN недоступен"
	if target != "" {
		title = "Ошибка VPN-соединения"
	}
	c.add(now, "outage", "outage", title, message, target, source, 15*time.Minute)
}
func (c *Center) Recovered(now time.Time) {
	c.ConnectionRecovered(now, "", model.ApplicationInfo{})
}
func (c *Center) ConnectionRecovered(now time.Time, target string, source model.ApplicationInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Before(c.outageUntil) {
		c.outageUntil = time.Time{}
		c.add(now, "recovered", "recovered", "Защита восстановлена", "Одобренные адреса снова доступны через VPN.", target, source, time.Minute)
	}
}
func (c *Center) FailedDirect(now time.Time, target string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := policy.Group(target)
	// Only the preceding failure matters for the two-in-a-minute threshold.
	id := maphash.String(c.seed, key)
	until, ok := c.failures[id]
	if !ok && len(c.failures) >= maxKeys {
		c.pruneLocked(now)
		if len(c.failures) >= maxKeys {
			return
		}
	}
	c.failures[id] = now.Add(time.Minute)
	if !now.Before(until) || now.Sub(c.globalSuggestion) < 5*time.Minute {
		return
	}
	if c.add(now, "suggestion", "suggest:"+key, "Не удаётся подключиться", "Можно попробовать разрешить VPN. Причиной также может быть сбой самого сайта.", target, model.ApplicationInfo{}, time.Hour) {
		c.globalSuggestion = now
	}
}

func (c *Center) Revoked(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.add(now, "revoked", "revoked", "Доступ к VPN отозван или истёк", "Откройте приложение и войдите снова.", "", model.ApplicationInfo{}, 15*time.Minute)
}

func (c *Center) List() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(time.Now())
	items := append([]Event{}, c.items...)
	for i := range items {
		if items[i].Source != nil {
			source := *items[i].Source
			items[i].Source = &source
		}
	}
	return items
}

func (c *Center) NewApplication(now time.Time, source model.ApplicationInfo, target string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.globalSuggestion) < 5*time.Minute {
		return
	}
	if c.add(now, "application", "app:"+source.ID, "Новое приложение", "Нет ответа напрямую. Откройте Сеть, чтобы выбрать VPN для приложения или только отдельных адресов.", target, source, 24*time.Hour) {
		c.globalSuggestion = now
	}
}

func (c *Center) DirectUnavailable(now time.Time, target string, source model.ApplicationInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.globalSuggestion) < 5*time.Minute {
		return
	}
	if c.add(now, "suggestion", "suggest:"+policy.Group(target), "Нет ответа напрямую", "Прямое подключение несколько раз завершилось ошибкой. Можно разрешить VPN; причиной также может быть сбой самого сервиса.", target, source, time.Hour) {
		c.globalSuggestion = now
	}
}

// Notice carries no free-form text. Each OS renders its own fixed copy by kind.
type Notice struct {
	ID   int64  `json:"id"`
	Kind string `json:"kind"`
}

func (c *Center) LastID() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return int64(c.next)
}

// Reading does not acknowledge delivery or consume the UI's bounded history.
func (c *Center) NoticesAfter(after int64) []Notice {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(time.Now())
	var notices []Notice
	// Timestamps may arrive out of order. Expiration can remove events
	// from the middle of the sequence, so use the original event ID.
	for _, e := range c.items {
		id, err := strconv.ParseInt(e.ID, 10, 64)
		if err != nil {
			continue
		}
		if id > after {
			notices = append(notices, Notice{id, e.Kind})
		}
	}
	return notices
}
