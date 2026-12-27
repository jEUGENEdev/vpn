package client

import (
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"strings"

	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

const (
	TrafficSelective = "selective"
	TrafficAll       = "all"
	TrafficDual      = "dual"
)

func validTrafficMode(mode string) bool {
	return mode == "" || mode == TrafficSelective || mode == TrafficAll || mode == TrafficDual
}

func (c *Client) trafficModeLocked() string {
	if c.config.TrafficMode == "" {
		return TrafficSelective
	}
	return c.config.TrafficMode
}

// Build a fresh instance before publishing a mode or credential change. An
// in-flight dial holding the old instance must never enter the replacement.
func (cfg Config) openSecondary() (*transport.Runtime, error) {
	if cfg.TrafficMode != TrafficDual {
		return nil, nil
	}
	if cfg.External != nil {
		if cfg.Secondary != "" || !cfg.External.Valid() {
			return nil, errors.New("проверьте параметры второго VPN")
		}
		return nil, nil
	}
	if cfg.Secondary == "" {
		return nil, errors.New("сначала добавьте профиль второго VPN")
	}
	outbound, err := cfg.Secondary.Config()
	if err != nil {
		return nil, err
	}
	if cfg.Disabled {
		return nil, nil
	}
	r := new(transport.Runtime)
	if err := r.Apply(outbound); err != nil {
		return nil, errors.New("не удалось запустить второй VPN")
	}
	return r, nil
}

func (c *Client) replaceSecondaryLocked(next *transport.Runtime) {
	c.selectAdapterLocked()
	if c.secondary != nil {
		c.secondary.Close()
	}
	c.secondary = next
}

// Import is a separate, individually approved command on desktop. A delegated
// traffic-mode change can select an existing profile but cannot replace it.
func (c *Client) secondaryAction(fields map[string]any) error {
	if fields["confirm"] != true {
		return errors.New("подтвердите изменение второго VPN")
	}
	if fields["remove"] == true {
		if len(fields) != 2 {
			return errors.New("неверная команда удаления")
		}
		c.change.Lock()
		defer c.change.Unlock()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed || c.powerPending || c.trafficModeLocked() == TrafficDual {
			return errors.New("перед удалением второго VPN переключите режим трафика")
		}
		next := c.config
		next.Secondary = ""
		next.External = nil
		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if err = secure.Save(filepath.Join(c.dir, "profile.json"), raw); err != nil {
			return err
		}
		c.config = next
		return nil
	}
	if _, ok := fields["app_id"]; ok {
		p, err := transport.ParseCompanion(fields)
		if err != nil {
			return err
		}
		return c.setTrafficMode(TrafficDual, "", p)
	}
	uri, _ := fields["uri"].(string)
	uri = strings.TrimSpace(uri)
	if uri == "" || len(fields) != 2 {
		return errors.New("укажите ссылку второго VPN")
	}
	return c.setTrafficMode(TrafficDual, transport.SecondaryURI(uri), nil)
}

// Mode is local to this device. Changing it must neither erase app decisions
// nor let existing/in-flight connections outlive the user's new policy.
func (c *Client) SetTrafficMode(mode string) error {
	return c.setTrafficMode(mode, "", nil)
}

func (c *Client) setTrafficMode(mode string, imported transport.SecondaryURI, external *transport.Companion) (result error) {
	if mode == "" || !validTrafficMode(mode) {
		return errors.New("неверный режим трафика")
	}
	c.change.Lock()
	defer c.change.Unlock()
	if mode == TrafficDual {
		c.refreshVPNAdapters()
	}
	c.mu.Lock()
	prepared := false
	defer func() {
		c.mu.Unlock()
		if prepared {
			result = errors.Join(result, c.applyApplicationScope())
		}
	}()
	if c.closed {
		return errors.New("client stopped")
	}
	if c.powerPending {
		return errors.New("дождитесь переключения VPN")
	}
	if c.trafficModeLocked() == mode && imported == "" && external == nil {
		return nil
	}
	next := c.config
	next.TrafficMode = mode
	if imported != "" || external != nil {
		next.Secondary, next.External = imported, external
	}
	if mode == TrafficDual && next.External != nil && !c.companionAllowedLocked(next.External) {
		return errors.New("выберите установленное приложение без полного доверия и сервер вне защищённых адресов «Сети»")
	}
	if mode == TrafficDual && next.External != nil && !c.adapterAvailableLocked(next.External.Adapter) {
		return errors.New("адаптер второго VPN недоступен. Подключите другой клиент и заново выберите его адаптер")
	}
	candidate, err := next.openSecondary()
	if err != nil {
		return err
	}
	defer func() {
		if candidate != nil {
			candidate.Close()
		}
	}()
	apps := maps.Clone(c.apps)
	c.mu.Unlock()
	err = c.prepareApplicationScope(mode, apps)
	c.mu.Lock()
	if err != nil {
		return err
	}
	prepared = true
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = secure.Save(filepath.Join(c.dir, "profile.json"), raw); err != nil {
		return err
	}
	c.config = next
	c.routeEpoch++
	for conn := range c.active {
		delete(c.active, conn)
		conn.Close()
	}
	c.replaceSecondaryLocked(candidate)
	candidate = nil
	clear(c.vpnFailures)
	c.vpnFailed = false
	return nil
}
