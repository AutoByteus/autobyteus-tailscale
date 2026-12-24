package vpnprogram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/AutoByteus/autobyteus-tailscale/internal/control"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn"
	"github.com/AutoByteus/autobyteus-tailscale/internal/vpn/server"
)

// input is every field the actions take; each action reads its own.
type input struct {
	Port         int            `json:"port"`
	Address      string         `json:"address"`
	Code         string         `json:"code"`
	Device       string         `json:"device"`
	Name         string         `json:"name"`
	DomainUpdate *server.Domain `json:"domainUpdate"`
}

// answer answers one action. A refusal is an answer. Anything unexpected is an error without details: an error's
// text goes into the extension's log and must never carry a code, a key or a password.
func (p *program) answer(ctx context.Context, action string, raw json.RawMessage) (any, error) {
	result, err := p.act(ctx, action, raw)
	var refusal vpn.Refusal
	if errors.As(err, &refusal) {
		return refusal, nil
	}
	var known *control.Error
	if err != nil && !errors.As(err, &known) {
		p.config.Logf("%s failed: %v", action, err)
		return nil, control.Fail("FAILED", "That did not work.")
	}
	return result, err
}

func (p *program) act(ctx context.Context, action string, raw json.RawMessage) (any, error) {
	if action == "localHost" {
		return p.localHost(raw)
	}
	var in input
	if len(raw) > 0 && json.Unmarshal(raw, &in) != nil {
		return nil, control.Fail("BAD_INPUT", "The input of this action could not be read.")
	}
	switch action {
	case "status":
		return p.status(), nil
	case "machines":
		return p.machines(), nil
	case "page":
		return p.page(), nil
	case "version":
		return map[string]any{"version": p.config.Version}, nil
	case "start":
		return p.start(in)
	case "join":
		return p.join(ctx, in)
	case "leave":
		return p.leave()
	case "phones":
		if running, _ := p.roles(); running != nil {
			return running.Phones(), nil
		}
		return []server.PhoneState{}, nil
	case "addPhone":
		running, _ := p.roles()
		if running == nil {
			return nil, vpn.Refuse("notServer")
		}
		return running.AddPhone(in.Device)
	case "addComputer", "makeFile", "remove", "setAddress", "retry", "namePhone":
		running, _ := p.roles()
		if running == nil {
			return nil, vpn.Refuse("NOT_SERVER")
		}
		return p.actOnServer(ctx, running, action, in)
	default:
		return nil, control.Fail("UNKNOWN_ACTION", fmt.Sprintf("%q is not an action of this program", action))
	}
}

func (p *program) actOnServer(ctx context.Context, running *server.Server, action string, in input) (any, error) {
	switch action {
	case "addComputer":
		return running.NewJoinCode(in.Device)
	case "makeFile":
		return running.MakeFile(in.Name, in.Device)
	case "namePhone":
		return map[string]any{}, running.NamePhone(in.Device, in.Name)
	case "remove":
		if err := running.Remove(in.Device); err != nil {
			return nil, err
		}
	case "setAddress":
		if err := running.SetAddress(ctx, in.Address, in.Port, in.DomainUpdate); err != nil {
			return nil, err
		}
	case "retry":
		if err := running.Retry(); err != nil {
			return nil, err
		}
	}
	return p.page(), nil
}

func (p *program) localHost(raw json.RawMessage) (any, error) {
	var host *vpn.Host
	if len(raw) > 0 && json.Unmarshal(raw, &host) != nil {
		return nil, control.Fail("BAD_INPUT", "The input of this action could not be read.")
	}
	if host == nil {
		return map[string]any{}, nil
	}
	p.mu.Lock()
	if host.Name = vpn.CleanName(host.Name); host.Name == "" {
		host.Name = p.host.Name
	}
	p.host = *host
	running := p.server
	p.mu.Unlock()
	if running != nil {
		running.LocalHost(*host)
	}
	return map[string]any{}, nil
}

// pageStarting is the page while this computer is being set up as a server.
type pageStarting struct {
	State string `json:"state"` // "starting"
}

// pageNew is the page of a computer that is not set up: it joins a VPN, and starts one where canStart says so.
type pageNew struct {
	State    string `json:"state"` // "new"
	CanStart bool   `json:"canStart"`
}

func (p *program) page() any {
	p.mu.Lock()
	runningServer, runningMember, starting, host := p.server, p.member, p.starting, p.host
	p.mu.Unlock()
	switch {
	case starting:
		return pageStarting{State: "starting"}
	case runningServer != nil:
		return runningServer.Page()
	case runningMember != nil:
		return runningMember.Page()
	}
	return pageNew{State: "new", CanStart: host.CanStart()}
}

func (p *program) status() vpn.RoleStatus {
	p.mu.Lock()
	runningServer, runningMember, starting := p.server, p.member, p.starting
	p.mu.Unlock()
	switch {
	case runningServer != nil:
		return runningServer.Status()
	case runningMember != nil:
		return runningMember.Status()
	case starting:
		return vpn.RoleStatus{State: vpn.StateUnreachable, Range: vpn.Network.String()}
	}
	return vpn.RoleStatus{State: vpn.StateNotJoined, Range: vpn.Network.String()}
}

func (p *program) machines() []vpn.RoleMachine {
	runningServer, runningMember := p.roles()
	switch {
	case runningServer != nil:
		return runningServer.Machines()
	case runningMember != nil:
		return runningMember.Machines()
	}
	return []vpn.RoleMachine{}
}
