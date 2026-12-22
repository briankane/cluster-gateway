package spire_test

import (
	"context"
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/utils/clock"

	"github.com/oam-dev/cluster-gateway/credential-providers/sdk"
	"github.com/oam-dev/cluster-gateway/credential-providers/sdk/schema"
	"github.com/oam-dev/cluster-gateway/credential-providers/spire"
)

const validConfig = `{"endpoint":"https://prod-eu.test:6443","caData":"LS0t"}`

func newProvider(o spire.Options) *spire.Provider {
	GinkgoHelper()
	p, err := spire.New(context.Background(), o)
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(p.Close)
	return p
}

func request(cluster string) sdk.CredentialRequest {
	return sdk.CredentialRequest{Cluster: cluster, ConfigJSON: []byte(validConfig), Endpoint: "https://" + cluster + ".test:6443"}
}

var _ = Describe("SPIRE provider", func() {
	ctx := context.Background()

	It("returns the agent's JWT-SVID and its own expiry", func() {
		agent := startAgent(clock.RealClock{}, gatewayID)
		cred, err := newProvider(spire.Options{Hub: "hub1", Socket: agent.socket}).GetCredential(ctx, request("prod-eu"))
		Expect(err).NotTo(HaveOccurred())
		Expect(cred.Token == agent.tokens()[0]).To(BeTrue(), "the token is not the agent's")
		Expect(cred.ClientCertPEM).To(BeEmpty())
		Expect(cred.ClientKeyPEM).To(BeEmpty())
		Expect(cred.Expiration).To(BeTemporally("~", time.Now().Add(15*time.Minute), 5*time.Second))
	})

	It("addresses each token to the requested cluster alone", func() {
		agent := startAgent(clock.RealClock{}, gatewayID)
		p := newProvider(spire.Options{Hub: "hub1", Socket: agent.socket})
		for i, cluster := range []string{"prod-eu", "prod-us", "a.b"} {
			_, err := p.GetCredential(ctx, request(cluster))
			Expect(err).NotTo(HaveOccurred())
			Expect(agent.seen()[i].Audience).To(Equal([]string{"kubevela:hub1:" + cluster}))
		}
	})

	DescribeTable("refuses a cluster name that could reach another audience", func(cluster string) {
		agent := startAgent(clock.RealClock{}, gatewayID)
		_, err := newProvider(spire.Options{Hub: "hub1", Socket: agent.socket}).GetCredential(ctx, request(cluster))
		Expect(sdk.IsInvalidConfig(err)).To(BeTrue(), "error: %v", err)
		Expect(agent.seen()).To(BeEmpty())
	},
		Entry("with a colon", "a:b"), Entry("empty", ""), Entry("with a space", "A b"), Entry("with a newline", "a\n"))

	It("does not choose between several identities", func() {
		agent := startAgent(clock.RealClock{}, "spiffe://hub.test/other", gatewayID)
		_, err := newProvider(spire.Options{Hub: "hub1", Socket: agent.socket}).GetCredential(ctx, request("prod-eu"))
		Expect(err).To(MatchError(ContainSubstring("--spiffe-id")))
		for _, token := range agent.tokens() {
			Expect(err.Error()).NotTo(ContainSubstring(token))
		}
	})

	It("asks for the configured identity", func() {
		agent := startAgent(clock.RealClock{}, "spiffe://hub.test/other", gatewayID)
		_, err := newProvider(spire.Options{Hub: "hub1", Socket: agent.socket, SPIFFEID: gatewayID}).GetCredential(ctx, request("prod-eu"))
		Expect(err).NotTo(HaveOccurred())
		Expect(agent.seen()[0].SpiffeId).To(Equal(gatewayID))
	})

	It("reports a workload without an identity as refused", func() {
		agent := startAgent(clock.RealClock{})
		p := newProvider(spire.Options{Hub: "hub1", Socket: agent.socket})
		_, err := p.GetCredential(ctx, request("prod-eu"))
		Expect(sdk.IsPermissionDenied(err)).To(BeTrue(), "error: %v", err)
		Expect(p.Check(ctx)).NotTo(Succeed())
	})

	It("reports an absent agent promptly as unavailable", func() {
		p := newProvider(spire.Options{Hub: "hub1", Socket: filepath.Join(GinkgoT().TempDir(), "absent.sock")})
		short, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, err := p.GetCredential(short, request("prod-eu"))
		Expect(sdk.IsUnavailable(err)).To(BeTrue(), "error: %v", err)
		Expect(p.Check(short)).NotTo(Succeed())
		Expect(short.Err()).NotTo(HaveOccurred())
	})

	It("names SPIRE when the agent does not answer, before the caller gives up", func() {
		agent := startAgent(clock.RealClock{}, gatewayID)
		agent.hang = true
		short, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, err := newProvider(spire.Options{Hub: "hub1", Socket: agent.socket, Timeout: 50 * time.Millisecond}).GetCredential(short, request("prod-eu"))
		Expect(sdk.IsUnavailable(err)).To(BeTrue(), "error: %v", err)
		Expect(err).To(MatchError(ContainSubstring("the SPIRE agent did not answer within 50ms")))
		Expect(short.Err()).NotTo(HaveOccurred())
	})

	It("is healthy with an identity, without asking for a token", func() {
		agent := startAgent(clock.RealClock{}, gatewayID)
		Expect(newProvider(spire.Options{Hub: "hub1", Socket: agent.socket}).Check(ctx)).To(Succeed())
		Expect(agent.seen()).To(BeEmpty())
	})

	DescribeTable("provider-config", func(config string, valid bool) {
		v, err := schema.Compile((&spire.Provider{}).Schema())
		Expect(err).NotTo(HaveOccurred())
		if valid {
			Expect(v.Validate([]byte(config))).To(Succeed())
		} else {
			Expect(v.Validate([]byte(config))).NotTo(Succeed())
		}
	},
		Entry("endpoint and CA", validConfig, true),
		Entry("no CA", `{"endpoint":"https://a.test"}`, false),
		Entry("empty CA", `{"endpoint":"https://a.test","caData":""}`, false),
		Entry("no endpoint", `{"caData":"LS0t"}`, false),
		Entry("endpoint over http", `{"endpoint":"http://a.test","caData":"LS0t"}`, false),
		Entry("an audience", `{"endpoint":"https://a.test","caData":"LS0t","audience":"kubevela:hub1:prod-us"}`, false),
		Entry("a SPIFFE ID", `{"endpoint":"https://a.test","caData":"LS0t","spiffeId":"spiffe://hub.test/admin"}`, false),
		Entry("a hub", `{"endpoint":"https://a.test","caData":"LS0t","hub":"hub2"}`, false),
	)

	DescribeTable("refuses options", func(o spire.Options) {
		_, err := spire.New(ctx, o)
		Expect(err).To(HaveOccurred())
	},
		Entry("no hub", spire.Options{Socket: "/x.sock"}),
		Entry("hub with a colon", spire.Options{Hub: "hub1:s1", Socket: "/x.sock"}),
		Entry("relative socket", spire.Options{Hub: "hub1", Socket: "x.sock"}),
		Entry("SPIFFE ID without a path", spire.Options{Hub: "hub1", Socket: "/x.sock", SPIFFEID: "spiffe://hub.test"}),
		Entry("not a SPIFFE ID", spire.Options{Hub: "hub1", Socket: "/x.sock", SPIFFEID: "https://hub.test/x"}),
	)
})
