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

## Troubleshooting

### Services time out on clusters using Cilium without kube-proxy

When Cilium runs with `kubeProxyReplacement: true`, NetBird peers may time out connecting to a Service exposed through a `NetworkRouter`, even though:

* the `NetworkRouter` and `NetworkResource` are `Ready` and the routing peers are connected
* the same Service responds from inside the routing peer's pod
* Cilium reports no dropped packets

By default, Cilium picks a Service's backend when a pod opens a connection. Routing peers forward packets from other peers instead of opening the connections themselves, so the Service's ClusterIP is never translated to a backend pod. Limiting Cilium's socket load balancer to the host namespace makes Cilium translate this traffic as well.

**1. Check whether this applies to your cluster**

```shell
kubectl -n kube-system exec ds/cilium -c cilium-agent -- cilium-dbg status --verbose | grep -E "KubeProxyReplacement:|Socket LB Coverage"
```

`KubeProxyReplacement: True` together with `Socket LB Coverage: Full` means the setting below is not active.

**2. Change the Cilium configuration**

Add these values to the ones you install Cilium with. If you manage Cilium through GitOps, change them there.

```yaml
socketLB:
  enabled: true
  hostNamespaceOnly: true
```

If you manage Cilium directly with Helm, you can set them on the existing release instead. Replace `<version>` with the Cilium version you already run, so that this does not upgrade Cilium too.

```shell
helm upgrade cilium cilium --repo https://helm.cilium.io --version <version> \
  --namespace kube-system \
  --reuse-values \
  --set socketLB.enabled=true \
  --set socketLB.hostNamespaceOnly=true
```

**3. Restart the Cilium agents**

The agents only read the setting when they start.

```shell
kubectl -n kube-system rollout restart daemonset/cilium
kubectl -n kube-system rollout status daemonset/cilium
```

**4. Verify the change**

Run the command from step 1 again. It should now show `Socket LB Coverage: Hostns-only`, and peers should be able to reach the Service.

> [!NOTE]
> This setting affects the whole cluster, not only NetBird. Cilium then translates Service traffic from pods per packet instead of once per connection, which can add a small overhead. Try it outside production first.

Results can vary with the Cilium version and configuration. If peers still cannot connect, add your Cilium version and Helm values to [#215](https://github.com/netbirdio/kubernetes-operator/issues/215).

## API

| Kind | API Version |
|------|-------------|
| [SetupKey](docs/api-reference.md#setupkey) | `netbird.io/v1alpha1` |
| [Group](docs/api-reference.md#group) | `netbird.io/v1alpha1` |
| [Policy](docs/api-reference.md#policy) | `netbird.io/v1alpha1` |
| [NetworkRouter](docs/api-reference.md#networkrouter) | `netbird.io/v1alpha1` |
| [NetworkResource](docs/api-reference.md#networkresource) | `netbird.io/v1alpha1` |
| [NetworkEgress](docs/api-reference.md#networkegress) | `netbird.io/v1alpha1` |
| [SidecarProfile](docs/api-reference.md#sidecarprofile) | `netbird.io/v1alpha1` |
| [ClusterProxy](docs/api-reference.md#clusterproxy) | `netbird.io/v1alpha1` |
