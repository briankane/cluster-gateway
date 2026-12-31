# SPIRE credential provider

Reaches spoke clusters with the hub's SPIFFE identity. For each cluster the provider asks the hub's SPIRE for a JWT-SVID, a token that lives minutes and is addressed to that cluster alone, and cluster-gateway sends it as the bearer token. The spoke's API server trusts the hub's SPIRE as a JWT issuer. No long-lived credential is stored on the hub, and nothing runs on the spoke.

It suits clusters whose API server flags you control. Managed control planes that don't accept an `AuthenticationConfiguration` file need another provider.

## What a spoke accepts

| Part of the token | Value | Set by |
| --- | --- | --- |
| Audience | `kubevela:<hub>:<cluster>` | The provider, from its `--hub` and the name of the cluster Secret. |
| Subject | The provider's SPIFFE ID | SPIRE, for the provider's container only. |
| Lifetime | `jwtTtl` of the `ClusterSPIFFEID` | SPIRE. The spoke refuses more than 900 seconds. |

A token for one cluster is refused by every other. On the spoke the hub is always the user `kubevela:hub:<hub>:bridge`, in no group. It starts with no permissions: grant it what the hub does as itself, and `impersonate` on the users it may act as.

## Setting it up

You need SPIRE on the hub with its CSI driver, its controller manager and its OIDC discovery provider, the last reachable over HTTPS from each spoke's API servers, and spokes on Kubernetes 1.34 or later (1.30 to 1.33 with `apiserver.config.k8s.io/v1beta1`).

1. On the hub, turn on `featureGate.clusterCredentialProviders` in the cluster-gateway chart, and apply [`examples/provider.yaml`](examples/provider.yaml) with your own `--hub`.
2. On each spoke, put [`examples/spoke-authentication.yaml`](examples/spoke-authentication.yaml) where `--authentication-config` points, with your issuer, SPIFFE ID, hub and cluster name.
3. In each spoke, apply [`examples/spoke-rbac.yaml`](examples/spoke-rbac.yaml) with the users the hub may act as.
4. On the hub, create the cluster Secret from [`examples/cluster-secret.yaml`](examples/cluster-secret.yaml). Its `provider-config` takes `endpoint` and `caData`, both required, and nothing else.

| Flag | Default | |
| --- | --- | --- |
| `--hub` | none, required | Name of this hub, a DNS label. |
| `--workload-api-socket` | `/spiffe-workload-api/spire-agent.sock` | Path of the SPIFFE Workload API socket. |
| `--spiffe-id` | none | The identity to use, when SPIRE issues the container several. |

`--name` defaults to `spire`. The other flags are the [SDK's](../README.md#options-and-flags).

## Running it

- **Keep `jwtTtl` at 5 to 15 minutes.** The SPIRE agent, the provider and cluster-gateway each hold a token for part of its life, so the token cluster-gateway gets can have about a quarter of it left.
- **When SPIRE is away**, clusters stay reachable on the tokens held, for less than `jwtTtl`. Run more than one SPIRE server if that is too short.
- **When the OIDC discovery provider is away**, running API servers keep the keys they have. One that restarts refuses the hub's tokens until the discovery provider is back.
- **To cut the hub off from a spoke**, remove its entry from the spoke's `AuthenticationConfiguration`, or the hub user's RBAC. Revoking a signing key in SPIRE is not enough: an API server keeps the old key until it next fetches the key set.
- **Whoever can edit a cluster's Secret** can point it at a server of their own, which then receives tokens for that cluster until they expire. Guard those Secrets as you would the clusters.
