// SPDX-License-Identifier: BSD-3-Clause

package controller

import (
	"testing"

	"github.com/go-openapi/testify/v2/assert"
	"github.com/go-openapi/testify/v2/require"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwv1alpha2 "sigs.k8s.io/gateway-api/apis/v1alpha2"

	nbv1alpha1 "github.com/netbirdio/kubernetes-operator/api/v1alpha1"
	"github.com/netbirdio/kubernetes-operator/internal/k8sutil"
)

// The fake client stands in for the API server, which lets the same cases run
// against both TCPRoute versions.
var tcpRouteVersions = []string{"v1", "v1alpha2"}

const tcpRouteNamespace = "netbird"

func newTCPRoute(version, namespace, name string, parent gwv1.ParentReference, services ...string) client.Object {
	objectMeta := metav1.ObjectMeta{Name: name, Namespace: namespace, UID: types.UID(namespace + "/" + name)}
	parents := gwv1.CommonRouteSpec{ParentRefs: []gwv1.ParentReference{parent}}
	// One rule per backend, so that backends are collected across rules.
	backends := make([][]gwv1.BackendRef, 0, len(services))
	for _, service := range services {
		backends = append(backends, []gwv1.BackendRef{{BackendObjectReference: gwv1.BackendObjectReference{Name: gwv1.ObjectName(service)}}})
	}
	if version == gwv1alpha2.GroupVersion.Version {
		route := &gwv1alpha2.TCPRoute{ObjectMeta: objectMeta, Spec: gwv1alpha2.TCPRouteSpec{CommonRouteSpec: parents}}
		for _, refs := range backends {
			route.Spec.Rules = append(route.Spec.Rules, gwv1alpha2.TCPRouteRule{BackendRefs: refs})
		}
		return route
	}
	route := &gwv1.TCPRoute{ObjectMeta: objectMeta, Spec: gwv1.TCPRouteSpec{CommonRouteSpec: parents}}
	for _, refs := range backends {
		route.Spec.Rules = append(route.Spec.Rules, gwv1.TCPRouteRule{BackendRefs: refs})
	}
	return route
}

func newTCPRouteClient(t *testing.T, objects ...client.Object) client.Client {
	t.Helper()

	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, gwv1.Install(scheme))
	require.NoError(t, gwv1alpha2.Install(scheme))
	require.NoError(t, nbv1alpha1.AddToScheme(scheme))
	return client.WithFieldOwner(fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build(), "netbird-operator")
}

// tcpRouteFixtures returns a GatewayClass, its programmed Gateway "private",
// the Gateway's NetworkRouter and a Service for each name.
func tcpRouteFixtures(controller gwv1.GatewayController, programmed metav1.ConditionStatus, services ...string) []client.Object {
	fixed := []client.Object{
		&gwv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "netbird-private"},
			Spec:       gwv1.GatewayClassSpec{ControllerName: controller},
		},
		&gwv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: "private", Namespace: tcpRouteNamespace},
			Spec: gwv1.GatewaySpec{
				GatewayClassName: "netbird-private",
				Listeners:        []gwv1.Listener{{Name: "router", Protocol: "gateway.netbird.io/NetworkRouter"}},
			},
			Status: gwv1.GatewayStatus{Conditions: []metav1.Condition{{
				Type:   string(gwv1.GatewayConditionProgrammed),
				Status: programmed,
			}}},
		},
		&nbv1alpha1.NetworkRouter{ObjectMeta: metav1.ObjectMeta{Name: "router", Namespace: tcpRouteNamespace}},
	}
	objects := make([]client.Object, 0, len(fixed)+len(services))
	objects = append(objects, fixed...)
	for _, name := range services {
		objects = append(objects, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: tcpRouteNamespace, UID: types.UID(name)},
		})
	}
	return objects
}

func reconcileTCPRoute(t *testing.T, k8sClient client.Client, version string, route client.Object) error {
	t.Helper()

	rec := &TCPRouteReconciler{Client: k8sClient, Version: version}
	_, err := rec.Reconcile(t.Context(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
	return err
}

func deleteTCPRoute(t *testing.T, k8sClient client.Client, version string, route client.Object) {
	t.Helper()

	require.NoError(t, k8sClient.Get(t.Context(), client.ObjectKeyFromObject(route), route))
	require.NoError(t, k8sClient.Delete(t.Context(), route))
	require.NoError(t, reconcileTCPRoute(t, k8sClient, version, route))
	err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(route), route)
	require.True(t, kerrors.IsNotFound(err), "the route is gone, got: %v", err)
}

func getNetworkResource(t *testing.T, k8sClient client.Client, name string) (*nbv1alpha1.NetworkResource, error) {
	t.Helper()

	netResource := &nbv1alpha1.NetworkResource{}
	err := k8sClient.Get(t.Context(), client.ObjectKey{Namespace: tcpRouteNamespace, Name: name}, netResource)
	return netResource, err
}

func TestTCPRouteRoutesForGateway(t *testing.T) {
	t.Parallel()

	for _, version := range tcpRouteVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			gw := &gwv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: "private", Namespace: tcpRouteNamespace}}
			route := func(namespace, name string, parent gwv1.ParentReference) client.Object {
				return newTCPRoute(version, namespace, name, parent)
			}
			k8sClient := newTCPRouteClient(t,
				gw,
				route("netbird", "same-namespace", gwv1.ParentReference{Name: "private"}),
				route("default", "cross-namespace", gwv1.ParentReference{Name: "private", Namespace: new(gwv1.Namespace("netbird"))}),
				// Names a Gateway of the same name in its own namespace, not this one.
				route("default", "own-namespace", gwv1.ParentReference{Name: "private"}),
				route("netbird", "other-gateway", gwv1.ParentReference{Name: "public"}),
			)
			rec := &TCPRouteReconciler{Client: k8sClient, Version: version}

			got := rec.routesForGateway(t.Context(), gw)
			assert.ElementsMatch(t, []reconcile.Request{
				{NamespacedName: types.NamespacedName{Namespace: "netbird", Name: "same-namespace"}},
				{NamespacedName: types.NamespacedName{Namespace: "default", Name: "cross-namespace"}},
			}, got, "routes reconciled for a change to Gateway netbird/private")
		})
	}
}

// A route creates a NetworkResource for each backend Service and removes them
// again when the route is deleted.
func TestTCPRouteReconcile(t *testing.T) {
	t.Parallel()

	for _, version := range tcpRouteVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			route := newTCPRoute(version, tcpRouteNamespace, "web", gwv1.ParentReference{Name: "private"}, "web", "api")
			k8sClient := newTCPRouteClient(t, append(tcpRouteFixtures(GatewayControllerName, metav1.ConditionTrue, "web", "api"), route)...)

			require.NoError(t, reconcileTCPRoute(t, k8sClient, version, route))
			// A second reconcile changes nothing.
			require.NoError(t, reconcileTCPRoute(t, k8sClient, version, route))
			for _, name := range []string{"web", "api"} {
				netResource, err := getNetworkResource(t, k8sClient, name)
				require.NoError(t, err)
				assert.Equal(t, name, netResource.Spec.ServiceRef.Name)
				assert.Equal(t, "router", netResource.Spec.NetworkRouterRef.Name)
				require.Len(t, netResource.OwnerReferences, 2)
				assert.Equal(t, gwv1.GroupName+"/"+version, netResource.OwnerReferences[1].APIVersion)
			}

			deleteTCPRoute(t, k8sClient, version, route)
			for _, name := range []string{"web", "api"} {
				_, err := getNetworkResource(t, k8sClient, name)
				assert.True(t, kerrors.IsNotFound(err), "NetworkResource %s is gone, got: %v", name, err)
			}
		})
	}
}

func TestTCPRouteSkipped(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		controller gwv1.GatewayController
		programmed metav1.ConditionStatus
	}{
		{name: "Gateway not programmed", controller: GatewayControllerName, programmed: metav1.ConditionFalse},
		{name: "Gateway of another controller", controller: "example.com/gateway", programmed: metav1.ConditionTrue},
	} {
		for _, version := range tcpRouteVersions {
			t.Run(tc.name+" "+version, func(t *testing.T) {
				t.Parallel()

				route := newTCPRoute(version, tcpRouteNamespace, "web", gwv1.ParentReference{Name: "private"}, "web")
				k8sClient := newTCPRouteClient(t, append(tcpRouteFixtures(tc.controller, tc.programmed, "web"), route)...)

				require.NoError(t, reconcileTCPRoute(t, k8sClient, version, route))
				_, err := getNetworkResource(t, k8sClient, "web")
				assert.True(t, kerrors.IsNotFound(err), "no NetworkResource, got: %v", err)
				require.NoError(t, k8sClient.Get(t.Context(), client.ObjectKeyFromObject(route), route))
				assert.Empty(t, route.GetFinalizers())
			})
		}
	}
}

func TestTCPRouteMissingBackend(t *testing.T) {
	t.Parallel()

	for _, version := range tcpRouteVersions {
		t.Run(version, func(t *testing.T) {
			t.Parallel()

			route := newTCPRoute(version, tcpRouteNamespace, "web", gwv1.ParentReference{Name: "private"}, "missing")
			k8sClient := newTCPRouteClient(t, append(tcpRouteFixtures(GatewayControllerName, metav1.ConditionTrue), route)...)

			err := reconcileTCPRoute(t, k8sClient, version, route)
			assert.True(t, kerrors.IsNotFound(err), "the reconcile is retried, got: %v", err)
			// The route can still be deleted.
			deleteTCPRoute(t, k8sClient, version, route)
		})
	}
}

// A NetworkResource owned through v1alpha2 is cleaned up once the operator
// watches v1.
func TestTCPRouteDeleteAfterVersionChange(t *testing.T) {
	t.Parallel()

	route := newTCPRoute("v1", tcpRouteNamespace, "web", gwv1.ParentReference{Name: "private"}, "web")
	route.SetFinalizers([]string{k8sutil.Finalizer("tcproute")})
	netResource := &nbv1alpha1.NetworkResource{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web",
			Namespace: tcpRouteNamespace,
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: "v1", Kind: "Service", Name: "web", UID: "web", Controller: new(true)},
				{APIVersion: gwv1alpha2.GroupVersion.String(), Kind: "TCPRoute", Name: "web", UID: route.GetUID()},
			},
		},
	}
	k8sClient := newTCPRouteClient(t, append(tcpRouteFixtures(GatewayControllerName, metav1.ConditionTrue, "web"), route, netResource)...)

	deleteTCPRoute(t, k8sClient, "v1", route)
	_, err := getNetworkResource(t, k8sClient, "web")
	assert.True(t, kerrors.IsNotFound(err), "the NetworkResource is gone, got: %v", err)
}
