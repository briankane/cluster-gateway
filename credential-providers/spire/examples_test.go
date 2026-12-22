package spire_test

import (
	"os"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"sigs.k8s.io/yaml"

	"github.com/oam-dev/cluster-gateway/credential-providers/sdk/schema"
	"github.com/oam-dev/cluster-gateway/credential-providers/spire"
)

func example(name string, into any) {
	GinkgoHelper()
	b, err := os.ReadFile("examples/" + name)
	Expect(err).NotTo(HaveOccurred())
	Expect(yaml.Unmarshal(b, into)).To(Succeed())
}

var _ = Describe("examples", func() {
	var secret struct {
		Metadata   struct{ Name string }
		StringData map[string]string
	}
	BeforeEach(func() { example("cluster-secret.yaml", &secret) })

	It("has a provider-config the provider accepts", func() {
		v, err := schema.Compile([]byte(spire.Schema))
		Expect(err).NotTo(HaveOccurred())
		Expect(v.Validate([]byte(secret.StringData["provider-config"]))).To(Succeed())
	})

	It("has the cluster accept the audience the provider asks for", func() {
		var auth struct {
			JWT []struct{ Issuer struct{ Audiences []string } }
		}
		example("spoke-authentication.yaml", &auth)
		p := newProvider(spire.Options{Hub: "hub1", Socket: "/x.sock"})
		Expect(auth.JWT).To(HaveLen(1))
		Expect(auth.JWT[0].Issuer.Audiences).To(Equal([]string{p.Audience(secret.Metadata.Name)}))
	})
})
