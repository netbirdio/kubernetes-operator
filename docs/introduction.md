# Introduction to the NetBird Kubernetes Operator

The NetBird Kubernetes Operator connects a Kubernetes cluster to a [NetBird](https://netbird.io) private network. You describe what you want in YAML, and the operator configures both NetBird and the cluster to match.

- [The problem it solves](#the-problem-it-solves)
- [Concepts](#concepts)
- [Architecture](#architecture)
- [Features](#features)
- [Typical setup](#typical-setup)

## The problem it solves

A service inside Kubernetes is normally reachable only from inside that cluster. To reach it from a laptop, another cluster or an office network, you usually open a public load balancer, run a VPN server, or rely on `kubectl port-forward`.

NetBird provides an encrypted private network built on WireGuard. Without this operator, you would have to deploy NetBird clients into the cluster yourself, create setup keys, create networks and resources in NetBird, add DNS records, and keep all of it up to date by hand. The operator automates that work.

It helps with these questions:

- **Private inbound:** how does my laptop reach a service in the cluster?
- **Public inbound:** how do I publish a web app on a public domain without opening the cluster?
- **Outbound:** how do my pods reach a database that lives on the NetBird network?
- **Pod as a peer:** how do I make one workload a full member of the NetBird network?
- **Cluster access:** how do engineers run `kubectl` without a public API server or shared tokens?

## Concepts

| Term | Meaning |
|------|---------|
| Peer | Any device running NetBird: a laptop, a server or a pod. |
| Management | NetBird's control server (NetBird Cloud or self-hosted). It knows all peers, groups, networks and policies. |
| Setup key | A credential that lets a new peer join without a person logging in. |
| Group | A label on peers or resources. NetBird access policies are written between groups. |
| Network and resource | A NetBird network is a private location. A resource is one address inside it that peers may reach. |
| Routing peer | A peer that forwards traffic between NetBird and the resources behind it. It is the door into the cluster. |
| Operator and CRD | A program that watches custom Kubernetes objects, defined by CRDs, and keeps reality matching them. |

## Architecture

The operator is the control plane. It creates and maintains things, but your traffic never passes through it. Traffic flows through the NetBird pods that it deploys or injects.

```mermaid
flowchart LR
    yaml["Your custom resources"]
    subgraph cluster["Kubernetes cluster"]
        operator["NetBird Operator"]
        router["Routing peers"]
        proxy["API proxy"]
        sidecar["Sidecars in your pods"]
    end
    mgmt["NetBird Management"]

    yaml -- "watched by" --> operator
    operator -- "REST API" --> mgmt
    operator -- "deploys" --> router
    operator -- "deploys" --> proxy
    operator -- "injects" --> sidecar
```

One object in Kubernetes usually becomes several objects in NetBird and in the cluster.

## Features

| You want to | You create | You get |
|-------------|------------|---------|
| Add an entry point to the cluster | `NetworkRouter` | A NetBird network and highly available routing peers |
| Expose a Service privately | `NetworkResource` | The Service reachable by name from NetBird peers |
| Reach services outside the cluster | `NetworkEgress` | An in-cluster Service that leads to a NetBird destination |
| Make a pod a peer | `SidecarProfile` | A NetBird client injected into matching pods |
| Use `kubectl` over NetBird | `ClusterProxy` | An identity-aware proxy in front of the Kubernetes API |
| Publish a web app | Gateway API `HTTPRoute` | A public hostname served by NetBird's reverse proxy |
| Manage setup keys | `SetupKey` | A key in NetBird, stored in a Kubernetes Secret |
| Manage groups | `Group` | A group in NetBird |

All fields are listed in the [API reference](api-reference.md).

### NetworkRouter: the door into the cluster

This is usually the first thing you create. You give it the name of a DNS zone that already exists in NetBird.

```yaml
apiVersion: netbird.io/v1alpha1
kind: NetworkRouter
metadata:
  name: prod
  namespace: netbird
spec:
  dnsZoneRef:
    name: prod.company.internal
```

The operator creates the network, a group, a setup key and a Deployment of routing peers.

- It runs 3 replicas by default, spread across nodes where possible, with a PodDisruptionBudget.
- A peer that stays logged out is restarted so that it enrolls again.
- You can override the image, log level, replica count and pod settings.
- Each router pod also runs `kube-egress-forwarder`, which handles outbound traffic.

### NetworkResource: expose a Service privately

Point it at a Service in the same namespace and at a router.

```yaml
apiVersion: netbird.io/v1alpha1
kind: NetworkResource
metadata:
  name: grafana
  namespace: monitoring
spec:
  networkRouterRef:
    name: prod
    namespace: netbird
  serviceRef:
    name: grafana
  groups:
    - name: monitoring
```

The operator registers the Service's cluster IP as a NetBird resource and creates a DNS record in the form `service.namespace.zone`. The group, which must already exist in NetBird, is what your access policies refer to.

In this example, engineers on NetBird open `grafana.monitoring.prod.company.internal`. Nothing is exposed to the internet.

```mermaid
flowchart LR
    laptop["Your laptop (NetBird peer)"]
    subgraph cluster["Kubernetes cluster"]
        router["Routing peer"]
        svc["Service"]
        app["App pod"]
    end

    laptop -- "encrypted tunnel" --> router --> svc --> app
```

The app needs no changes and doesn't know that NetBird exists.

### NetworkEgress: let pods reach things on NetBird

This is the reverse direction. You name a destination (one IP address or one exact domain) and its ports.

```yaml
apiVersion: netbird.io/v1alpha1
kind: NetworkEgress
metadata:
  name: office-db
  namespace: default
spec:
  networkRouterRef:
    name: prod
    namespace: netbird
  target:
    fqdn:
      hostname: db.office.internal
  ports:
    - name: postgres
      port: 5432
```

The operator creates an ordinary Service named `office-db`. Your app connects to `office-db:5432`, the connection lands on a router pod, and it is forwarded over NetBird to the destination. The app pod needs no NetBird client and no special privileges.

```mermaid
flowchart LR
    subgraph cluster["Kubernetes cluster"]
        app["App pod"]
        svc["Service office-db:5432"]
        router["Router pod: kube-egress-forwarder and NetBird client"]
    end
    db["Office Postgres (on NetBird)"]

    app --> svc --> router -- "encrypted tunnel" --> db
```

Many apps share the same router pods, so only those pods need to join NetBird.

### SidecarProfile: make a pod a peer

You define a label selector and a setup key.

```yaml
apiVersion: netbird.io/v1alpha1
kind: SetupKey
metadata:
  name: ci-runner
  namespace: ci
spec:
  name: ci-runner
  ephemeral: true
---
apiVersion: netbird.io/v1alpha1
kind: SidecarProfile
metadata:
  name: ci-runner
  namespace: ci
spec:
  setupKeyRef:
    name: ci-runner
  podSelector:
    matchLabels:
      app: ci-runner
```

When a matching pod is created, the operator's admission webhook adds a NetBird client to it. The pod gets its own NetBird identity and can talk to other peers directly. This suits CI runners, batch jobs and agents that need to reach many private systems.

- Pods that already exist are not changed. Recreate them to inject the client.
- Without a `podSelector`, the profile applies to every pod in the namespace.
- If several profiles match a pod, the first by name is used.
- The client runs as a native Kubernetes sidecar by default, or as a regular container.
- You can add extra DNS labels (the `SetupKey` then needs `allowExtraDnsLabels: true`) and override the image, environment, probes and security context.

### ClusterProxy: kubectl without tokens

A `ClusterProxy` deploys [netbird-kubeapi-proxy](https://github.com/netbirdio/netbird-kubeapi-proxy), with 3 replicas by default. Engineers connected to NetBird run `kubectl` against it. The proxy works out who they are from their NetBird connection, and Kubernetes RBAC decides what they may do.

For example, you can give everyone in the NetBird group `kubernetes-read` read-only access to production. Removing someone from the group removes that access.

You also need a ServiceAccount that is allowed to impersonate users and groups. See the [cluster proxy example](../examples/cluster-proxy/cluster-proxy.yaml).

### Gateway API: publish an app on a public domain

This is optional and off by default. To use it:

1. Install the Gateway API CRDs from the experimental channel, which includes `TCPRoute`.
2. Set `gatewayAPI.enabled=true` in the Helm chart.
3. Create a `GatewayClass` and a `Gateway` that points at your `NetworkRouter`.
4. Write an `HTTPRoute` with a hostname and a backend Service.

The operator registers the Service as a resource and creates a NetBird reverse proxy service for the hostname. See the [Gateway API examples](../examples/gateway-api).

```mermaid
flowchart LR
    browser["Browser (no NetBird needed)"]
    rp["NetBird reverse proxy"]
    subgraph cluster["Kubernetes cluster"]
        router["Routing peer"]
        svc["App Service"]
    end

    browser -- "public web" --> rp -- "encrypted tunnel" --> router --> svc
```

The cluster needs no public IP or open inbound port.

A `TCPRoute` registers its backend Service as a private resource and creates no public endpoint.

> **Warning:** an `HTTPRoute` creates a public endpoint even if it is attached to a `netbird-private` gateway.

### SetupKey and Group: NetBird objects as YAML

These let you manage setup keys and groups through GitOps. A `SetupKey` is written into a Secret, can be ephemeral, can have an expiry and auto-assigned groups, and is recreated if it stops being valid. A `Group` is created, renamed and deleted along with its object.

## Typical setup

1. Create a NetBird API key and store it in the cluster:

   ```shell
   kubectl create namespace netbird
   kubectl -n netbird create secret generic netbird-mgmt-api-key --from-literal NB_API_KEY=<your-api-key>
   ```

2. Install [cert-manager](https://cert-manager.io), which the chart uses by default for the webhook certificate.
3. Install the operator with Helm. If you self-host NetBird, also set `--set managementURL=<your-management-url>`.

   ```shell
   helm upgrade --install --create-namespace -n netbird netbird-operator oci://ghcr.io/netbirdio/helm-charts/netbird-operator
   ```

4. Create a DNS zone in NetBird, for example `prod.company.internal`.
5. Apply a `NetworkRouter` that references the zone, and wait for it to become Ready.
6. Apply a `NetworkResource` for each Service you want to reach.
7. In NetBird, create access policies that say which groups may reach those resources.
8. Add egress, sidecars, a `ClusterProxy` or Gateway routes as you need them.

For more detail, see the [Getting Started guide](https://docs.netbird.io/manage/integrations/kubernetes).
