package vpnprogram

import (
	"context"
	"strings"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/codes"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/member"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/server"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/state"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/wgkey"
)

func (p *program) setStarting(starting bool) {
	p.mu.Lock()
	p.starting = starting
	p.mu.Unlock()
}

// start sets this computer up as the server of a new VPN.
func (p *program) start(in input) (any, error) {
	p.changing.Lock()
	defer p.changing.Unlock()
	if runningServer, runningMember := p.roles(); runningServer != nil || runningMember != nil {
		return nil, vpn.Refuse("ALREADY_SET_UP")
	}
	p.mu.Lock()
	host := p.host
	p.mu.Unlock()
	if !host.CanStart() {
		return nil, vpn.Refuse("CANNOT_START")
	}
	p.setStarting(true)
	defer p.setStarting(false)
	// The program's context, not the request's: a start that began is finished or fails as a whole.
	created, err := server.Create(p.ctx, p.serverEnv(), host, in.Port, strings.TrimSpace(in.Address))
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.server = created
	// The node may have said more about the computer meanwhile.
	latest := p.host
	p.mu.Unlock()
	created.LocalHost(latest)
	return created.Page(), nil
}

// join makes this computer a member of the code's VPN. An old membership stays until the new server has answered.
func (p *program) join(ctx context.Context, in input) (any, error) {
	code, err := codes.ParseJoinCode(in.Code)
	if err != nil {
		return nil, vpn.Refuse("CODE_WRONG")
	}
	p.changing.Lock()
	defer p.changing.Unlock()
	runningServer, old := p.roles()
	if runningServer != nil {
		if runningServer.PublicKey() == code.ServerKey {
			return nil, vpn.Refuse("CODE_OWN")
		}
		return nil, vpn.Refuse("ALREADY_SET_UP")
	}
	p.mu.Lock()
	name := p.host.Name
	p.mu.Unlock()
	var key wgkey.Key
	if old != nil && old.Saved().Server.PublicKey == code.ServerKey {
		// The same server: with the key it knows, this computer keeps its row there.
		key = old.Saved().PrivateKey
	} else if key, err = wgkey.NewPrivate(); err != nil {
		return nil, err
	}
	joined, err := member.Join(ctx, p.memberEnv(), code, key, name)
	if err != nil {
		return nil, err
	}
	if old != nil {
		old.Stop()
		p.mu.Lock()
		p.member = nil
		p.mu.Unlock()
	}
	if err := state.SaveMember(p.config.StateDir, joined); err != nil {
		return nil, err
	}
	running, err := member.Open(p.memberEnv(), *joined, true)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.member = running
	p.mu.Unlock()
	return running.Page(), nil
}

func (p *program) leave() (any, error) {
	p.changing.Lock()
	defer p.changing.Unlock()
	_, running := p.roles()
	if running == nil {
		return nil, vpn.Refuse("NOT_MEMBER")
	}
	running.Stop()
	p.mu.Lock()
	p.member = nil
	p.mu.Unlock()
	if err := state.Remove(p.config.StateDir); err != nil {
		return nil, err
	}
	return p.page(), nil
}
