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
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwv1alpha2 "sigs.k8s.io/gateway-api/apis/v1alpha2"

	nbv1alpha1 "github.com/netbirdio/kubernetes-operator/api/v1alpha1"
	"github.com/netbirdio/kubernetes-operator/internal/k8sutil"
)

// A route needs its Gateway to clean up after itself, so a Gateway deleted
// together with its routes has to outlive them. The fake client stands in for
// the API server because the envtest suite has no TCPRoute.
func TestGatewayDeleteWaitsForRoutes(t *testing.T) {
	t.Parallel()

	const namespace = "netbird"
	parents := func(name gwv1.ObjectName) gwv1.CommonRouteSpec {
		return gwv1.CommonRouteSpec{ParentRefs: []gwv1.ParentReference{{Name: name}}}
	}
	httpRoute := func(parent gwv1.ObjectName) *gwv1.HTTPRoute {
		return &gwv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: namespace},
			Spec:       gwv1.HTTPRouteSpec{CommonRouteSpec: parents(parent)},
		}
	}
	tcpRoute := func(parent gwv1.ObjectName) *gwv1alpha2.TCPRoute {
		return &gwv1alpha2.TCPRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: namespace},
			Spec:       gwv1alpha2.TCPRouteSpec{CommonRouteSpec: parents(parent)},
		}
	}

	for _, tc := range []struct {
		name  string
		route client.Object
		waits bool
	}{
		{name: "no routes"},
		{name: "HTTPRoute", route: httpRoute("private"), waits: true},
		{name: "HTTPRoute of another Gateway", route: httpRoute("public")},
		{name: "TCPRoute", route: tcpRoute("private"), waits: true},
		{name: "TCPRoute of another Gateway", route: tcpRoute("public")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			k8sClient, gw := newGatewayClient(t, namespace, "private")
			if tc.route != nil {
				require.NoError(t, k8sClient.Create(t.Context(), tc.route.DeepCopyObject().(client.Object)))
			}
			require.NoError(t, k8sClient.Delete(t.Context(), gw))

			rec := &GatewayReconciler{Client: k8sClient}
			res, err := rec.Reconcile(t.Context(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
			require.NoError(t, err)
			err = k8sClient.Get(t.Context(), client.ObjectKeyFromObject(gw), &gwv1.Gateway{})
			if tc.waits {
				require.NoError(t, err, "the Gateway is kept while a route references it")
				assert.NotZero(t, res.RequeueAfter, "the Gateway is checked again")
				return
			}
			assert.True(t, kerrors.IsNotFound(err), "the Gateway is gone, got: %v", err)
		})
	}
}

// TestGatewayDeletedWithTCPRoute deletes a Gateway and its TCPRoute in one go,
// Gateway first, the way kubectl delete -f does.
func TestGatewayDeletedWithTCPRoute(t *testing.T) {
	t.Parallel()

	const namespace = "netbird"
	k8sClient, gw := newGatewayClient(t, namespace, "private")

	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: namespace, UID: "service"}}
	route := &gwv1alpha2.TCPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "web",
			Namespace:  namespace,
			UID:        "route",
			Finalizers: []string{k8sutil.Finalizer("tcproute")},
		},
		Spec: gwv1alpha2.TCPRouteSpec{
			CommonRouteSpec: gwv1.CommonRouteSpec{ParentRefs: []gwv1.ParentReference{{Name: gwv1.ObjectName(gw.Name)}}},
			Rules: []gwv1alpha2.TCPRouteRule{{
				BackendRefs: []gwv1.BackendRef{{BackendObjectReference: gwv1.BackendObjectReference{Name: gwv1.ObjectName(svc.Name)}}},
			}},
		},
	}
	netResource := &nbv1alpha1.NetworkResource{
		ObjectMeta: metav1.ObjectMeta{
			Name:      svc.Name,
			Namespace: namespace,
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: "v1", Kind: "Service", Name: svc.Name, UID: svc.UID, Controller: new(true)},
				{APIVersion: gwv1alpha2.GroupVersion.String(), Kind: "TCPRoute", Name: route.Name, UID: route.UID},
			},
		},
	}
	for _, obj := range []client.Object{svc, route, netResource} {
		require.NoError(t, k8sClient.Create(t.Context(), obj))
	}
	require.NoError(t, k8sClient.Delete(t.Context(), gw))
	require.NoError(t, k8sClient.Delete(t.Context(), route))

	gwRec := &GatewayReconciler{Client: k8sClient}
	gwReq := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gw)}
	routeRec := &TCPRouteReconciler{Client: k8sClient}
	routeReq := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)}

	_, err := gwRec.Reconcile(t.Context(), gwReq)
	require.NoError(t, err)
	_, err = routeRec.Reconcile(t.Context(), routeReq)
	require.NoError(t, err, "the TCPRoute is cleaned up")
	_, err = gwRec.Reconcile(t.Context(), gwReq)
	require.NoError(t, err)

	for _, obj := range []client.Object{route, netResource, gw} {
		err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(obj), obj)
		assert.True(t, kerrors.IsNotFound(err), "%T is gone, got: %v", obj, err)
	}
}

// newGatewayClient returns a client that holds an accepted GatewayClass and a
// Gateway of that class which the operator has already reconciled.
func newGatewayClient(t *testing.T, namespace, name string) (client.Client, *gwv1.Gateway) {
	t.Helper()

	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, gwv1.Install(scheme))
	require.NoError(t, gwv1alpha2.Install(scheme))
	require.NoError(t, nbv1alpha1.AddToScheme(scheme))

	gwc := &gwv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "netbird-private"},
		Spec:       gwv1.GatewayClassSpec{ControllerName: GatewayControllerName},
		Status: gwv1.GatewayClassStatus{Conditions: []metav1.Condition{{
			Type:   string(gwv1.GatewayClassConditionStatusAccepted),
			Status: metav1.ConditionTrue,
			Reason: string(gwv1.GatewayClassReasonAccepted),
		}}},
	}
	gw := &gwv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  namespace,
			Finalizers: []string{k8sutil.Finalizer("gateway")},
		},
		Spec: gwv1.GatewaySpec{GatewayClassName: gwv1.ObjectName(gwc.Name)},
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(gwc, gw).Build(), gw
}
