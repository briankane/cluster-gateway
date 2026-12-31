package spire_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"k8s.io/utils/clock"
)

const gatewayID = "spiffe://hub.test/kubevela/cluster-gateway"

// fakeAgent is a SPIFFE Workload API that issues the identities in ids, with expiries from clk.
type fakeAgent struct {
	workload.UnimplementedSpiffeWorkloadAPIServer
	socket string
	key    *ecdsa.PrivateKey
	ids    []string
	clk    clock.Clock

	mu       sync.Mutex
	failure  error
	hang     bool // answer no JWT-SVID request until the caller gives up
	requests []*workload.JWTSVIDRequest
	issued   []string
}

func startAgent(clk clock.Clock, ids ...string) *fakeAgent {
	GinkgoHelper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	// Not GinkgoT().TempDir(): its path can exceed what a unix socket allows.
	dir, err := os.MkdirTemp("", "spire")
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(os.RemoveAll, dir)
	a := &fakeAgent{socket: filepath.Join(dir, "agent.sock"), key: key, ids: ids, clk: clk}
	l, err := net.Listen("unix", a.socket)
	Expect(err).NotTo(HaveOccurred())
	srv := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(srv, a)
	go func() { _ = srv.Serve(l) }()
	DeferCleanup(srv.Stop)
	return a
}

// Refuse, MakeUnavailable, Reset and Calls make the agent the conformance suite's cloud.
func (a *fakeAgent) Refuse()          { a.fail(status.Error(codes.PermissionDenied, "no identity issued")) }
func (a *fakeAgent) MakeUnavailable() { a.fail(status.Error(codes.Unavailable, "server is away")) }
func (a *fakeAgent) Reset()           { a.fail(nil) }
func (a *fakeAgent) Calls() int       { return len(a.seen()) }

func (a *fakeAgent) fail(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failure = err
}

// seen returns the JWT-SVID requests so far, failed ones included.
func (a *fakeAgent) seen() []*workload.JWTSVIDRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*workload.JWTSVIDRequest(nil), a.requests...)
}

func (a *fakeAgent) tokens() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.issued...)
}

func (a *fakeAgent) FetchJWTSVID(ctx context.Context, req *workload.JWTSVIDRequest) (*workload.JWTSVIDResponse, error) {
	if md, _ := metadata.FromIncomingContext(ctx); len(md.Get("workload.spiffe.io")) == 0 {
		return nil, status.Error(codes.InvalidArgument, "security header missing")
	}
	if a.hang {
		<-ctx.Done()
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests = append(a.requests, req)
	if a.failure != nil {
		return nil, a.failure
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: a.key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return nil, err
	}
	resp := &workload.JWTSVIDResponse{}
	for _, id := range a.ids {
		if req.SpiffeId != "" && req.SpiffeId != id {
			continue
		}
		token, err := jwt.Signed(signer).Claims(jwt.Claims{
			Subject: id, Audience: req.Audience,
			IssuedAt: jwt.NewNumericDate(time.Now()), Expiry: jwt.NewNumericDate(a.clk.Now().Add(15 * time.Minute)),
		}).Serialize()
		if err != nil {
			return nil, err
		}
		a.issued = append(a.issued, token)
		resp.Svids = append(resp.Svids, &workload.JWTSVID{SpiffeId: id, Svid: token})
	}
	if len(resp.Svids) == 0 {
		return nil, status.Error(codes.PermissionDenied, "no identity issued")
	}
	return resp, nil
}

func (a *fakeAgent) FetchJWTBundles(_ *workload.JWTBundlesRequest, s grpc.ServerStreamingServer[workload.JWTBundlesResponse]) error {
	a.mu.Lock()
	err := a.failure
	if err == nil && len(a.ids) == 0 {
		err = status.Error(codes.PermissionDenied, "no identity issued")
	}
	a.mu.Unlock()
	if err != nil {
		return err
	}
	return s.Send(&workload.JWTBundlesResponse{Bundles: map[string][]byte{"spiffe://hub.test": []byte(`{"keys":[]}`)}})
}
