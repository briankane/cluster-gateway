package credentialprovider

import (
	"context"
	"errors"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/oam-dev/cluster-gateway/credential-providers/api/v1alpha1"
)

var _ = Describe("Resolver.CredentialRefused", func() {
	f := newScheduleFixture()

	var req Request
	BeforeEach(func() { req = f.request(Settings{}) })

	refused := func(used *Access) error {
		return f.resolver.CredentialRefused(context.Background(), req, used.Token, used.ClientCertificate)
	}
	expectRetry := func(err error) {
		GinkgoHelper()
		var e *Error
		Expect(errors.As(err, &e)).To(BeTrue(), "want *Error, got %v", err)
		Expect(e.Reason).To(Equal(ReasonProviderUnavailable))
		Expect(e.Status().Details.RetryAfterSeconds).To(Equal(int32(1)))
		Expect(e.Error()).NotTo(ContainSubstring("fake-spoke-"), "the error holds the cluster credential")
	}

	It("asks for another credential, naming the refused one by its hash, and has the request retried in a second", func() {
		used := f.mustResolve(req)

		expectRetry(refused(used))

		_, calls := f.prov.calls()
		Expect(calls).To(HaveLen(2))
		Expect(calls[0].GetRefusedSha256()).To(BeEmpty())
		Expect(calls[1].GetRefusedSha256()).To(Equal(v1alpha1.CredentialSHA256(used.Token, nil)))
		Expect(calls[1].GetEndpoint()).To(Equal(used.Endpoint))
		Expect(f.mustResolve(req).Token).NotTo(Equal(used.Token))
		Expect(f.credentialCalls()).To(Equal(2))
	})

	It("replaces a refused certificate", func() {
		pair := func(cert string) {
			f.prov.set(func() {
				f.prov.credential = &v1alpha1.Credential{Expiration: timestamppb.New(f.clk.Now().Add(time.Hour)),
					Value: &v1alpha1.Credential_ClientCertificate{ClientCertificate: &v1alpha1.ClientCertificate{CertPem: []byte(cert), KeyPem: []byte("key")}}}
			})
		}
		pair("one")
		used := f.mustResolve(req)
		pair("two")

		expectRetry(refused(used))

		Expect(string(f.mustResolve(req).ClientCertificate)).To(Equal("two"))
	})

	It("calls no provider when another credential is held by now", func() {
		used := f.mustResolve(req)
		expectRetry(refused(used))

		expectRetry(refused(used))

		Expect(f.credentialCalls()).To(Equal(2))
	})

	It("asks at most once a minute per cluster, and lets the 401 stand in between", func() {
		expectRetry(refused(f.mustResolve(req)))

		Expect(refused(f.mustResolve(req))).To(Succeed())
		f.clk.Step(59 * time.Second)
		Expect(refused(f.mustResolve(req))).To(Succeed())
		Expect(f.credentialCalls()).To(Equal(2))

		f.clk.Step(time.Second)
		expectRetry(refused(f.mustResolve(req)))
		Expect(f.credentialCalls()).To(Equal(3))
	})

	It("lets the 401 stand when the provider gives the same credential", func() {
		f.prov.set(func() {
			f.prov.credential = &v1alpha1.Credential{Value: &v1alpha1.Credential_Token{Token: "fixed"}, Expiration: timestamppb.New(f.clk.Now().Add(time.Hour))}
		})

		Expect(refused(f.mustResolve(req))).To(Succeed())
		Expect(f.credentialCalls()).To(Equal(2))
	})

	It("lets the 401 stand and keeps the credential when the provider is unavailable", func() {
		used := f.mustResolve(req)
		f.prov.set(func() { f.prov.credentialErr = status.Error(codes.Unavailable, "later") })

		Expect(refused(used)).To(Succeed())

		Expect(f.mustResolve(req).Token).To(Equal(used.Token))
		Expect(f.logLines("refused credential failed", `cluster="spoke"`, `code="Unavailable"`)).To(Equal(1))
	})

	It("returns the provider's refusal and holds nothing after it", func() {
		used := f.mustResolve(req)
		f.prov.set(func() { f.prov.credentialErr = status.Error(codes.PermissionDenied, "no longer") })

		err := refused(used)

		var e *Error
		Expect(errors.As(err, &e)).To(BeTrue(), "want *Error, got %v", err)
		Expect(e.Reason).To(Equal(ReasonAccessDenied))
		_, held := f.resolver.Describe(req)
		Expect(held).To(BeFalse())
	})

	It("lets the 401 stand when the cluster can no longer be resolved", func() {
		used := f.mustResolve(req)
		req.Config = []byte(`{"unknown":true}`)
		Expect(refused(used)).To(Succeed())
		Expect(f.credentialCalls()).To(Equal(1))
	})

	It("asks once for concurrent requests, all of which are retried", func() {
		used := f.mustResolve(req)
		f.prov.set(func() { f.prov.hold, f.prov.entered = make(chan struct{}), make(chan struct{}, 20) })

		errs := make(chan error, 20)
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() { errs <- refused(used) })
		}
		Eventually(f.prov.entered).Should(Receive())
		close(f.prov.hold)
		wg.Wait()
		close(errs)

		for err := range errs {
			expectRetry(err)
		}
		Expect(f.credentialCalls()).To(Equal(2))
	})
})
