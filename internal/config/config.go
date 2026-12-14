// Package config описывает структуры конфигурации клиента и сервера.
package config

import (
	"time"

	"github.com/toffeehpa/free-turn-proxy/internal/tunnel"
)

type TURNOpts struct {
	Host         string
	Port         string
	TransportUDP bool
	N            int
	Stagger      time.Duration
}

// ObfProfile - wire-профиль обфускации TURN-payload (internal/wire/).
type ObfProfile string

const (
	ObfProfileNone     ObfProfile = "none"
	ObfProfileRTPOpus  ObfProfile = "rtpopus"  // RTP/opus + ChaCha20-Poly1305 AEAD
	ObfProfileRTPOpus2 ObfProfile = "rtpopus2" // rtpopus + RTP header extension (мимикрия под WebRTC)
	ObfProfileRTPOpus3 ObfProfile = "rtpopus3" // rtpopus2 + abs-send-time + VAD + loss simulation + variable ts
	ObfProfileRTPVP8   ObfProfile = "rtpvp8"   // RTP/VP8: кадры с общим timestamp + ChaCha20-Poly1305, экспериментальный
	ObfProfileRTPH264  ObfProfile = "rtph264"  // как rtpvp8, но RTP/H.264 (Single NAL / FU-A), экспериментальный
)

type ObfOpts struct {
	Profile ObfProfile
	Key     []byte
	GenKey  bool
	Timing  time.Duration
}

func (o ObfOpts) Enabled() bool { return o.Profile != ObfProfileNone }

// ProxyMode задаёт тип прикладного трафика в TURN-туннеле.
type ProxyMode string

const (
	ProxyModeUDP ProxyMode = "udp" // UDP-релей датаграмм (WireGuard)
	ProxyModeTCP ProxyMode = "tcp" // TCP-форвардер через KCP+smux (Xray/sing-box)
)

type ProxyOpts struct {
	Bond    bool
	Mode    ProxyMode
	Listen  string
	Connect string
	Peer    string
}

type Platform string

const (
	PlatformDesktop Platform = "desktop"
	PlatformMobile  Platform = "mobile"
)

type VKOpts struct {
	Links          []string
	StreamsPerCred int
	ManualCaptcha  bool
	Platform       Platform
	Accounts       []VKAccount
	AccountsOnly   bool
}

// VKAccount - сессия аккаунта VK для -provider vkteams, когда гостя не пускают.
// P - кука p с login.vk.ru, UA и SecChUA - персона, с которой был вход.
type VKAccount struct {
	P        string `json:"p"`
	RemixSID string `json:"remixsid,omitempty"`
	UA       string `json:"ua,omitempty"`
	SecChUA  string `json:"secChUa,omitempty"`
}

type ProviderOpts struct {
	Name string
}

const (
	ProviderVK      = "vk"
	ProviderVKTeams = "vkteams"
	ProviderDirect  = "direct"
	ProviderSFU     = "sfu"
)

type DNSOpts struct {
	Mode    string
	Servers []string
}

type LogOpts struct {
	Debug bool
}

// TunnelOpts - параметры встроенного WireGuard/AmneziaWG userspace-туннеля.
type TunnelOpts struct {
	Mode   tunnel.Mode
	Config string
	MTU    int
}

func (t TunnelOpts) Enabled() bool { return t.Mode != "" && t.Mode != tunnel.ModeNone }

type Client struct {
	TURN     TURNOpts
	Obf      ObfOpts
	Proxy    ProxyOpts
	Provider ProviderOpts
	VK       VKOpts
	DNS      DNSOpts
	Log      LogOpts
	KCP      KCPOpts
	Tunnel   TunnelOpts
	SFU      SFUOpts
	ClientID string
	SubURL   string
	Routes   bool
	// Tun - поднять встроенный туннель из ссылки (пока только Windows).
	Tun     bool
	Control string
}

// SFUOpts - темп видеотрека для -provider sfu; ноль - дефолт канала.
type SFUOpts struct {
	FPS   int
	Batch int
}

type Server struct {
	Obf         ObfOpts
	Proxy       ProxyOpts
	Log         LogOpts
	KCP         KCPOpts
	ClientsFile string
}
