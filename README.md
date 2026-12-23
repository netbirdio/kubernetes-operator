# NetBird Kubernetes Operator

The NetBird Kubernetes Operator automates the provisioning of NetBird network access for services running in your cluster. It extends the Kubernetes API with CRDs, letting you manage NetBird peers, routes, and groups declaratively, the same way you manage the rest of your infrastructure.

# Features

* Declarative peer management - define NetBird peers as Kubernetes resources and let the operator handle provisioning and lifecycle
* Automatic secret management - setup keys and credentials are stored and rotated as Kubernetes secrets
* Namespace-scoped or cluster-wide - deploy per-namespace for multi-tenant clusters or cluster-wide for full coverage
* Works with any NetBird deployment - compatible with NetBird Cloud and self-hosted instances

## Getting Started

For full setup instructions, see the [Getting Started](https://docs.netbird.io/manage/integrations/kubernetes) documentation.

Once your secret is configured, install the operator with Helm.

```shell
helm upgrade --install --create-namespace -n netbird netbird-operator oci://ghcr.io/netbirdio/helm-charts/netbird-operator
```

## Upgrading

Helm installs CRDs but never upgrades them. Apply the CRDs of the new chart version before upgrading the operator, otherwise new fields may be dropped without an error.

```shell
helm show crds oci://ghcr.io/netbirdio/helm-charts/netbird-operator --version <version> | kubectl apply --server-side --force-conflicts -f -
helm upgrade -n netbird netbird-operator oci://ghcr.io/netbirdio/helm-charts/netbird-operator --version <version>
```

Pass the values you installed the operator with to `helm upgrade` as well. Do not delete CRDs to upgrade them, that deletes every resource of their kind.

## Exposing a load balancer IP

A NetworkResource exposes the ClusterIP of its Service. Set `spec.serviceRef.addressType` to `LoadBalancer` to expose the load balancer IP instead, see the [example](examples/network/networkresource-loadbalancer.yaml).

* The routing peers have to be able to reach the load balancer IP. The operator does not check this.
* Load balancers that only have a hostname are not supported.
* Changing the address type of an existing resource changes its address. Open connections may drop, and clients may use the old DNS record for up to five minutes.
* If the load balancer loses its IP, the resource is no longer ready but keeps its last address until there is a new one.
* Operator versions without `addressType` ignore it, so downgrading moves the resource back to the ClusterIP.

## API

| Kind | API Version |
|------|-------------|
| [SetupKey](docs/api-reference.md#setupkey) | `netbird.io/v1alpha1` |
| [Group](docs/api-reference.md#group) | `netbird.io/v1alpha1` |
| [NetworkRouter](docs/api-reference.md#networkrouter) | `netbird.io/v1alpha1` |
| [NetworkResource](docs/api-reference.md#networkresource) | `netbird.io/v1alpha1` |
| [NetworkEgress](docs/api-reference.md#networkegress) | `netbird.io/v1alpha1` |
| [SidecarProfile](docs/api-reference.md#sidecarprofile) | `netbird.io/v1alpha1` |
| [ClusterProxy](docs/api-reference.md#clusterproxy) | `netbird.io/v1alpha1` |
