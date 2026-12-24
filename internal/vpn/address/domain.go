package address

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// ProviderOther is a domain provider the owner names by its update address.
const ProviderOther = "other"

// providers are the update addresses of the domain providers the program knows. All speak DynDNS2.
var providers = map[string]string{
	"strato": "https://dyndns.strato.com/nic/update",
	"noip":   "https://dynupdate.no-ip.com/nic/update",
	"dynu":   "https://api.dynu.com/nic/update",
}

// UpdateURL is where a provider takes updates; ok is false for an unknown provider and for an address that is not
// an https address.
func UpdateURL(provider, updateAddress string) (string, bool) {
	if provider != ProviderOther {
		known, ok := providers[provider]
		return known, ok
	}
	parsed, err := url.Parse(updateAddress)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || len(updateAddress) > 512 {
		return "", false
	}
	return updateAddress, true
}

// Result is what came of one domain update.
type Result int

const (
	// Updated: the name points at the address.
	Updated Result = iota
	// Refused: the provider does not accept the request. It is not sent again until the owner changes it.
	Refused
	// Unreachable: no usable answer. It is sent again later.
	Unreachable
)

// Update is one DynDNS2 request.
type Update struct {
	URL, User, Password, Name, UserAgent string
	IP                                   netip.Addr
}

// Send asks the provider to point Name at IP.
func Send(ctx context.Context, client *http.Client, update Update) Result {
	target, err := url.Parse(update.URL)
	if err != nil || target.Scheme != "https" {
		return Refused
	}
	query := target.Query()
	query.Set("hostname", update.Name)
	query.Set("myip", update.IP.String())
	target.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return Refused
	}
	request.SetBasicAuth(update.User, update.Password)
	request.Header.Set("User-Agent", update.UserAgent)
	response, err := client.Do(request)
	if err != nil {
		return Unreachable
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		return Refused
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 256))
	if err != nil {
		return Unreachable
	}
	word, _, _ := strings.Cut(strings.TrimSpace(string(body)), " ")
	switch word {
	case "good", "nochg":
		if response.StatusCode == http.StatusOK {
			return Updated
		}
	// DynDNS2: these are not to be repeated without the user's action.
	case "badauth", "notfqdn", "nohost", "numhost", "abuse", "badagent", "!donator":
		return Refused
	}
	return Unreachable
}
