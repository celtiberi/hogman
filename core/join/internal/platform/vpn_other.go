//go:build !darwin

package platform

import "github.com/celtiberi/hogman/core/join/internal/state"

func DetectSystemProxyState(_ []*state.AgentConfig) SystemProxyState {
	return SystemProxyState{}
}
