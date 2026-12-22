package client

import (
	"maps"
	"slices"
	"time"

	"github.com/jEUGENEdev/vpn/internal/events"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
)

// No live client references are needed to group activity. In particular a
// large ruleset must not serialize traffic with the desktop status poll.
type statusSnapshot struct {
	now                     time.Time
	epoch                   uint64
	fields                  map[string]any
	rules                   []string
	apps                    map[string]model.Application
	appInventory, dismissed map[string]bool
	observed                map[string]*observation
	pending                 map[string]time.Time
	requests                []model.Request
	vpnFailures             map[activeFlow]time.Time
	approved                map[string]bool
	hidden                  map[string]bool
	prompts                 map[string]string
}

func (c *Client) statusSnapshotLocked(now time.Time, fields map[string]any) *statusSnapshot {
	s := &statusSnapshot{
		now: now, epoch: c.routeEpoch, fields: fields, rules: c.effectiveRules(),
		apps: maps.Clone(c.apps), appInventory: maps.Clone(c.appInventory), dismissed: maps.Clone(c.dismissed),
		pending: maps.Clone(c.pending), requests: slices.Clone(c.requests), vpnFailures: maps.Clone(c.vpnFailures),
		observed: make(map[string]*observation, len(c.observed)),
	}
	for target, o := range c.observed {
		copy := *o
		copy.Sources = maps.Clone(o.Sources)
		copy.Failures = maps.Clone(o.Failures)
		for id, f := range copy.Failures {
			// The retry window is not part of the public status.
			copy.Failures[id] = &directFailureState{Last: f.Last, Failed: f.Failed}
		}
		s.observed[target] = &copy
	}
	for i := range s.requests {
		r := &s.requests[i]
		r.FailedDevices = maps.Clone(r.FailedDevices)
		r.Sources = slices.Clone(r.Sources)
	}
	return s
}

func (s *statusSnapshot) index() map[string]model.RuleSources {
	s.approved = make(map[string]bool, len(s.observed))
	s.hidden = make(map[string]bool)
	s.prompts = make(map[string]string)
	sources := map[string]map[string]model.ApplicationInfo{}
	unknown := map[string]bool{}
	indexTarget := func(target string) {
		if _, ok := s.approved[target]; ok {
			return
		}
		s.approved[target] = false
		normalized, err := policy.NormalizeTarget(target)
		o := s.observed[target]
		if err == nil {
			for _, r := range s.rules {
				if !policy.Matches(r, normalized) {
					continue
				}
				s.approved[target] = true
				if o == nil {
					continue
				}
				if sources[r] == nil {
					sources[r] = map[string]model.ApplicationInfo{}
				}
				unknown[r] = unknown[r] || !o.Unknown.IsZero()
				for id, src := range o.Sources {
					sources[r][id] = src.ApplicationInfo
				}
			}
		}
		if !s.approved[target] {
			for r := range s.dismissed {
				if policy.Matches(r, target) {
					s.hidden[target] = true
					break
				}
			}
		}
	}
	for target, o := range s.observed {
		indexTarget(target)
		// Deterministic choice when several observations need consent.
		suggest := func(id string) {
			if prev, ok := s.prompts[id]; !ok || target < prev {
				s.prompts[id] = target
			}
		}
		if s.approved[target] {
			if s.now.Sub(o.LastSeen) < events.Retention {
				for id := range o.Sources {
					suggest(id)
				}
			}
		} else if !s.hidden[target] && o.Failed && s.now.Sub(o.LastFailure) < events.Retention {
			for id, f := range o.Failures {
				if f.Failed && s.now.Sub(f.Last) < events.Retention {
					suggest(id)
				}
			}
		}
	}
	for _, r := range s.requests {
		indexTarget(r.Target)
	}
	for target := range s.pending {
		indexTarget(target)
	}
	result := make(map[string]model.RuleSources, len(sources))
	for rule, apps := range sources {
		result[rule] = model.RuleSources{Sources: sourceList(apps), Unknown: unknown[rule]}
	}
	return result
}

func (s *statusSnapshot) render() map[string]any {
	out := s.fields
	out["rules"] = s.rules
	out["rule_sources"] = s.index()
	requests := s.requestList()
	out["requests"] = requests
	out["request_groups"] = groupRequests(requests)
	out["applications"], out["pending_applications"] = s.applicationList()
	out["vpn_issues"] = s.vpnIssues()
	return out
}

func (c *Client) State() any { return c.stateWith((*statusSnapshot).render) }

func (c *Client) stateWith(render func(*statusSnapshot) map[string]any) map[string]any {
	for {
		snapshot := c.captureStatus()
		out := render(snapshot)
		c.mu.RLock()
		current := snapshot.epoch == c.routeEpoch
		c.mu.RUnlock()
		if current {
			return out
		}
		// A logout or policy change invalidates even a consistent older view.
	}
}
