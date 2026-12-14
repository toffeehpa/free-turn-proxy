package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/toffeehpa/free-turn-proxy/internal/proxy/bond"
	"github.com/toffeehpa/free-turn-proxy/internal/transport/kcpmux"
	"github.com/toffeehpa/free-turn-proxy/internal/tunnel"
)

// Validate проверяет валидность конфигурации Client.
func Validate(c *Client) error {
	if c == nil {
		return errors.New("nil client config")
	}
	if c.Proxy.Peer == "" {
		return errors.New("need peer address")
	}

	if err := validateProvider(c); err != nil {
		return err
	}
	if err := validateDNSMode(c.DNS.Mode); err != nil {
		return err
	}
	if err := validateObfProfile(c.Obf.Profile); err != nil {
		return err
	}
	if err := validateProxyMode(c.Proxy.Mode); err != nil {
		return err
	}
	if err := validateBond(c); err != nil {
		return err
	}
	if err := validateTunnel(c.Tunnel, c.Proxy.Mode); err != nil {
		return err
	}
	if err := validateKCPFor(c.KCP, c.Proxy.Mode); err != nil {
		return err
	}
	if c.TURN.Stagger < 0 {
		return errors.New("-alloc-stagger must not be negative")
	}
	return validateObfTiming(c.Obf)
}

var ErrBondConfig = errors.New("invalid bond configuration")

func validateBond(c *Client) error {
	if !c.Proxy.Bond {
		return nil
	}
	groups := 1
	if c.Provider.Name == ProviderVK {
		groups = max(len(c.VK.Links), 1)
	}
	if c.Proxy.Mode != ProxyModeTCP || c.TURN.N > bond.MaxLanes/groups {
		return fmt.Errorf("%w: -bond requires -mode tcp and at most %d sessions in total", ErrBondConfig, bond.MaxLanes)
	}
	return nil
}

func validateProvider(c *Client) error {
	switch c.Provider.Name {
	case ProviderDirect:
		return nil
	case ProviderSFU:
		if len(c.VK.Links) == 0 {
			return errors.New("sfu: need a VK Calls link (-links)")
		}
		if c.SFU.FPS < 0 || c.SFU.FPS > 240 {
			return fmt.Errorf("-sfu-fps %d: must be 0..240", c.SFU.FPS)
		}
		if c.SFU.Batch < 0 || c.SFU.Batch > 256 {
			return fmt.Errorf("-sfu-batch %d: must be 0..256", c.SFU.Batch)
		}
		return nil
	case ProviderVK:
		if len(c.VK.Links) == 0 {
			return errors.New("vk: need at least one link (-links / -link)")
		}
		return validateVKAuth(c.VK)
	case ProviderVKTeams:
		return validateVKTeams(c.VK)
	default:
		return fmt.Errorf("invalid -provider value %q: must be %s | %s | %s | %s", c.Provider.Name, ProviderVK, ProviderVKTeams, ProviderDirect, ProviderSFU)
	}
}

// validateVKAuth - общее у vk и vkteams: кеш учёток и персона авторизации.
func validateVKAuth(vk VKOpts) error {
	if vk.StreamsPerCred <= 0 {
		return errors.New("-streams-per-cred must be positive")
	}
	switch vk.Platform {
	case PlatformDesktop, PlatformMobile:
		return nil
	default:
		return fmt.Errorf("invalid -platform value %q: must be %s | %s", vk.Platform, PlatformDesktop, PlatformMobile)
	}
}

func validateVKTeams(vk VKOpts) error {
	if len(vk.Links) > 1 {
		return errors.New("vkteams: at most one link")
	}
	if vk.AccountsOnly && len(vk.Accounts) == 0 {
		return errors.New("-vk-accounts-only: no accounts in -vk-accounts")
	}
	for i, a := range vk.Accounts {
		if a.P == "" {
			return fmt.Errorf("vk account %d: empty p cookie", i+1)
		}
	}
	return validateVKAuth(vk)
}

func validateDNSMode(m string) error {
	switch m {
	case DNSModePlain, DNSModeDoH, DNSModeAuto:
		return nil
	default:
		return fmt.Errorf("invalid -dns-mode value %q: must be %s | %s | %s", m, DNSModePlain, DNSModeDoH, DNSModeAuto)
	}
}

func validateProxyMode(m ProxyMode) error {
	switch m {
	case ProxyModeUDP, ProxyModeTCP:
		return nil
	default:
		return fmt.Errorf("invalid -mode value %q: must be %s | %s", m, ProxyModeUDP, ProxyModeTCP)
	}
}

// validateKCPFor: -kcp-* настраивают ARQ, который живёт только в tcp-режиме.
func validateKCPFor(k KCPOpts, mode ProxyMode) error {
	if mode != ProxyModeTCP {
		if k.Profile != kcpmux.DefaultProfile() {
			return errors.New("-kcp-* supported only with -mode tcp")
		}
		return nil
	}
	return validateKCP(k.Profile)
}

// validateTunnel: встроенный WG гонит датаграммы, tcp-режим их не переносит.
func validateTunnel(t TunnelOpts, mode ProxyMode) error {
	if t.Mode != "" && !t.Mode.Valid() {
		return fmt.Errorf("invalid tunnel mode %q: must be %s | %s | %s",
			t.Mode, tunnel.ModeNone, tunnel.ModeWG, tunnel.ModeAWG)
	}
	if !t.Enabled() {
		return nil
	}
	if mode != ProxyModeUDP {
		return errors.New("tunnel requires -mode udp")
	}
	if strings.TrimSpace(t.Config) == "" {
		return errors.New("tunnel config is required")
	}
	if t.MTU <= 0 {
		return errors.New("tunnel MTU must be positive")
	}
	return nil
}

func ValidateServer(s *Server) error {
	if s == nil {
		return errors.New("nil server config")
	}
	if s.Proxy.Connect == "" {
		return errors.New("server address is required")
	}
	if err := validateObfProfile(s.Obf.Profile); err != nil {
		return err
	}
	if err := validateProxyMode(s.Proxy.Mode); err != nil {
		return err
	}
	if err := validateKCPFor(s.KCP, s.Proxy.Mode); err != nil {
		return err
	}
	return validateObfTiming(s.Obf)
}

func validateObfTiming(o ObfOpts) error {
	if o.Timing <= 0 {
		return nil
	}
	if o.Profile == ObfProfileRTPVP8 || o.Profile == ObfProfileRTPH264 {
		return fmt.Errorf("-obf-timing is not supported with %s", o.Profile)
	}
	if !o.Enabled() {
		return errors.New("-obf-timing requires -obf-profile != none")
	}
	return nil
}

func validateObfProfile(p ObfProfile) error {
	switch p {
	case ObfProfileNone, ObfProfileRTPOpus, ObfProfileRTPOpus2, ObfProfileRTPOpus3, ObfProfileRTPVP8, ObfProfileRTPH264:
		return nil
	default:
		return fmt.Errorf("invalid -obf-profile value %q: must be %s | %s | %s | %s | %s | %s", p,
			ObfProfileNone, ObfProfileRTPOpus, ObfProfileRTPOpus2, ObfProfileRTPOpus3, ObfProfileRTPVP8, ObfProfileRTPH264)
	}
}
