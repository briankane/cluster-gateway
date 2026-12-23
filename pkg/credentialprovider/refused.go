package credentialprovider

import (
	"bytes"
	"context"
	"errors"
	"time"

	"k8s.io/klog/v2"

	"github.com/oam-dev/cluster-gateway/credential-providers/api/v1alpha1"
)

const refusedEvery = time.Minute // at most one fetch per cluster after a refused credential

// CredentialRefused is called after the cluster answered 401 to the token, or the certificate, that Resolve
// returned for the request. The error is ProviderUnavailable with a retry hint of one second when another
// credential is held by now, or when the provider gives another one, which it is asked for at most once a minute
// per cluster. A provider that denies access, or finds the config invalid, ends the entry as it does on a refresh,
// and its error is returned. Otherwise the result is nil: nothing better is to be had, and the 401 stands.
func (r *Resolver) CredentialRefused(ctx context.Context, req Request, token string, cert []byte) error {
	reg, config, err := r.admit(ctx, req)
	if err != nil {
		return nil
	}
	s, key := slot{req.Provider, req.Cluster}, cacheKey(req.Provider, req.Cluster, config)
	refused := v1alpha1.CredentialSHA256(token, cert)
	_, err = shared(ctx, &r.cache.group, key+"/refused", func(ctx context.Context) (any, error) {
		now, claimed, endpoint := r.now(), false, ""
		r.cache.update(s, key, func(cur *entry) {
			// Another credential may be held by now.
			if claimed = now.Sub(cur.refusedAt) >= refusedEvery && bytes.Equal(cur.access.sha256(), refused); claimed {
				cur.refusedAt, endpoint = now, cur.access.Endpoint
			}
		})
		if !claimed {
			return nil, nil
		}
		c, e := r.credential(ctx, reg, req, config, endpoint, refused)
		if e != nil {
			klog.ErrorS(nil, "Provider credential load after a refused credential failed", "provider", req.Provider, "cluster", req.Cluster,
				"reason", e.Reason, "code", e.code, "requestID", e.requestID)
			if e.Reason == ReasonProviderUnavailable {
				return nil, nil
			}
			r.cache.drop(s, key)
			return nil, e
		}
		r.cache.update(s, key, func(cur *entry) {
			// Another credential was fetched meanwhile, for this endpoint or a new one.
			if bytes.Equal(cur.access.sha256(), refused) {
				cur.setCredential(c, now)
			}
		})
		return nil, nil
	})
	if e := (*Error)(nil); errors.As(err, &e) {
		return e
	}
	if held, ok := r.cache.peek(s, key); ok && bytes.Equal(held.access.sha256(), refused) {
		return nil
	}
	return &Error{Reason: ReasonProviderUnavailable, Provider: req.Provider, RetryAfterSeconds: 1,
		Message: "cluster " + req.Cluster + " refused its credential, which was replaced; retry the request"}
}

func (a Access) sha256() []byte { return v1alpha1.CredentialSHA256(a.Token, a.ClientCertificate) }
