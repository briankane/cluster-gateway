package spire_test

import (
	"k8s.io/utils/clock"

	"github.com/oam-dev/cluster-gateway/credential-providers/conformance"
	"github.com/oam-dev/cluster-gateway/credential-providers/spire"
)

var _ = conformance.Describe(func(clk clock.Clock) conformance.Harness {
	agent := startAgent(clk, gatewayID)
	return conformance.Harness{
		Provider:      newProvider(spire.Options{Hub: "hub1", Socket: agent.socket}),
		Cloud:         agent,
		ValidConfig:   []byte(validConfig),
		InvalidConfig: []byte(`{"endpoint":"https://prod-eu.test:6443"}`),
		Cluster:       "prod-eu",
		Endpoint:      "https://prod-eu.test:6443",
	}
})
