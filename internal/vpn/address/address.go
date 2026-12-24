// Package address knows where a VPN server is reached from outside: it asks for the public address, keeps a domain
// name pointing at it, and decides which address the server's codes carry.
package address

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Services answer with the address a request came from. The second is asked when the first gives none.
var Services = []string{"https://checkip.amazonaws.com", "https://api.ipify.org"}

// Timeout bounds one request to an outside service.
const Timeout = 5 * time.Second

// NewClient is the client for outside services: over IPv4, through no proxy, following no redirect.
func NewClient() *http.Client {
	dialer := &net.Dialer{Timeout: Timeout}
	return &http.Client{
		Timeout: Timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", address)
			},
			ForceAttemptHTTP2: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Lookup gives this computer's public IPv4 address.
type Lookup func(ctx context.Context) (netip.Addr, error)

var errNoAddress = errors.New("no service gave a public address")

// Ask is a Lookup that asks the services in their order.
func Ask(client *http.Client, services []string, userAgent string) Lookup {
	return func(ctx context.Context) (netip.Addr, error) {
		for _, service := range services {
			if address, err := ask(ctx, client, service, userAgent); err == nil {
				return address, nil
			}
		}
		return netip.Addr{}, errNoAddress
	}
}

func ask(ctx context.Context, client *http.Client, service, userAgent string) (netip.Addr, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, service, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	request.Header.Set("User-Agent", userAgent)
	response, err := client.Do(request)
	if err != nil {
		return netip.Addr{}, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 64))
	if err != nil || response.StatusCode != http.StatusOK {
		return netip.Addr{}, errNoAddress
	}
	address, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || !address.Is4() || !address.IsGlobalUnicast() || address.IsPrivate() {
		return netip.Addr{}, errNoAddress
	}
	return address, nil
}

// IsName says whether text is a domain name.
func IsName(text string) bool {
	if len(text) > 253 {
		return false
	}
	labels := strings.Split(text, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	// A last label of digits only is a mistyped IP address, not a name.
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// Valid says whether text is an address an owner may enter: an IP address or a domain name.
func Valid(text string) bool {
	if ip, err := netip.ParseAddr(text); err == nil {
		return !ip.IsUnspecified() && !ip.IsMulticast() && ip.Zone() == ""
	}
	return IsName(text)
}
