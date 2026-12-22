// Package spire is a credential provider that presents the hub's SPIFFE identity to clusters whose
// API server trusts the hub's SPIRE as a JWT issuer. Its tokens are JWT-SVIDs, each addressed to one
// cluster.
package spire

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/oam-dev/cluster-gateway/credential-providers/sdk"
)

// Schema is the provider-config: what cluster-gateway needs to connect to a cluster no cloud
// describes. Nothing about the token is in it, since whoever can write a cluster Secret must not
// choose the identity used or the cluster its token is good for.
const Schema = `{"type":"object","additionalProperties":false,"required":["endpoint","caData"],"properties":{` +
	`"endpoint":{"type":"string","pattern":"^https://[^\\s]+$","description":"URL of the cluster's API server"},` +
	`"caData":{"type":"string","minLength":1,"description":"CA of the API server's certificate, base64 PEM as in a kubeconfig"}}}`

const defaultTimeout = 8 * time.Second

// Neither pattern admits a colon, which separates the parts of an audience.
var (
	hubPattern     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	clusterPattern = regexp.MustCompile(`^[a-z0-9]([-.a-z0-9]{0,251}[a-z0-9])?$`)
)

var (
	_ sdk.Provider      = (*Provider)(nil)
	_ sdk.HealthChecker = (*Provider)(nil)
)

// Options configures a Provider.
type Options struct {
	// Hub names this hub in every audience, so that a cluster trusting two hubs of one trust domain
	// can tell them apart.
	Hub string
	// SPIFFEID is the identity to use. Needed only when the agent issues this workload several.
	SPIFFEID string
	// Socket is the absolute path of the SPIFFE Workload API socket.
	Socket string
	// Timeout bounds one fetch of a JWT-SVID. Default 8s, under cluster-gateway's 10s call timeout, so
	// that the caller learns SPIRE is what did not answer.
	Timeout time.Duration
}

// Provider fetches JWT-SVIDs from the SPIFFE Workload API.
type Provider struct {
	hub     string
	id      spiffeid.ID
	timeout time.Duration
	client  *workloadapi.Client
}

// New validates o and returns a Provider. The agent need not be up yet: each call reconnects as needed.
func New(ctx context.Context, o Options) (*Provider, error) {
	if !hubPattern.MatchString(o.Hub) {
		return nil, fmt.Errorf("invalid hub name %q: want a DNS label", o.Hub)
	}
	if !filepath.IsAbs(o.Socket) {
		return nil, fmt.Errorf("invalid Workload API socket %q: want an absolute path", o.Socket)
	}
	p := &Provider{hub: o.Hub, timeout: o.Timeout}
	if p.timeout <= 0 {
		p.timeout = defaultTimeout
	}
	if o.SPIFFEID != "" {
		id, err := spiffeid.FromString(o.SPIFFEID)
		if err != nil {
			return nil, fmt.Errorf("invalid SPIFFE ID %q: %w", o.SPIFFEID, err)
		}
		if id.Path() == "" {
			return nil, fmt.Errorf("invalid SPIFFE ID %q: it names a trust domain, not a workload", o.SPIFFEID)
		}
		p.id = id
	}
	client, err := workloadapi.New(ctx, workloadapi.WithAddr("unix://"+o.Socket))
	if err != nil {
		return nil, fmt.Errorf("connecting to the Workload API: %w", err)
	}
	p.client = client
	return p, nil
}

// Close closes the connection to the Workload API.
func (p *Provider) Close() error { return p.client.Close() }

// Schema returns the Schema constant.
func (p *Provider) Schema() []byte { return []byte(Schema) }

// Audience is what a token for cluster is addressed to, and the only audience that cluster should
// accept from this hub.
func (p *Provider) Audience(cluster string) string { return "kubevela:" + p.hub + ":" + cluster }

// GetCredential returns a JWT-SVID addressed to req.Cluster alone.
func (p *Provider) GetCredential(ctx context.Context, req sdk.CredentialRequest) (sdk.Credential, error) {
	if !clusterPattern.MatchString(req.Cluster) {
		return sdk.Credential{}, sdk.InvalidConfig(fmt.Errorf("invalid cluster name %q", req.Cluster))
	}
	fetchCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	svids, err := p.client.FetchJWTSVIDs(fetchCtx, jwtsvid.Params{Audience: p.Audience(req.Cluster), Subject: p.id})
	if err != nil {
		if fetchCtx.Err() != nil && ctx.Err() == nil {
			return sdk.Credential{}, sdk.Unavailable(fmt.Errorf("fetching a JWT-SVID: the SPIRE agent did not answer within %s", p.timeout))
		}
		return sdk.Credential{}, classify(fmt.Errorf("fetching a JWT-SVID: %w", err))
	}
	if len(svids) != 1 {
		return sdk.Credential{}, sdk.Unavailable(fmt.Errorf("the SPIRE agent issued this workload %d identities: set --spiffe-id to the one clusters trust", len(svids)))
	}
	return sdk.Credential{Token: svids[0].Marshal(), Expiration: svids[0].Expiry}, nil
}

// Check fails while the agent is away or issues this workload no identity. It mints nothing, and it
// passes while only the SPIRE server is away, when the agent still answers from its cache.
func (p *Provider) Check(ctx context.Context) error {
	if _, err := p.client.FetchJWTBundles(ctx); err != nil {
		return fmt.Errorf("fetching the JWT bundles: %w", err)
	}
	return nil
}

// classify marks an error for the SDK: the agent denies a workload it has no identity for, and
// anything else is transient.
func classify(err error) error {
	var s interface{ GRPCStatus() *status.Status }
	if errors.As(err, &s) && s.GRPCStatus().Code() == codes.PermissionDenied {
		return sdk.PermissionDenied(err)
	}
	return sdk.Unavailable(err)
}
