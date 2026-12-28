// SPDX-License-Identifier: BSD-3-Clause

package controller

import (
	"context"
	"fmt"

	"github.com/fluxcd/pkg/runtime/patch"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
	gwv1alpha2 "sigs.k8s.io/gateway-api/apis/v1alpha2"

	nbv1alpha1 "github.com/netbirdio/kubernetes-operator/api/v1alpha1"
	"github.com/netbirdio/kubernetes-operator/internal/gatewayutil"
	"github.com/netbirdio/kubernetes-operator/internal/k8sutil"
	nbv1alpha1ac "github.com/netbirdio/kubernetes-operator/pkg/applyconfigurations/api/v1alpha1"
)

type TCPRouteReconciler struct {
	client.Client

	// Version is the TCPRoute API version to watch, v1 or v1alpha2.
	Version string
}

func (r *TCPRouteReconciler) newRoute() client.Object {
	if r.Version == gwv1alpha2.GroupVersion.Version {
		return &gwv1alpha2.TCPRoute{}
	}
	return &gwv1.TCPRoute{}
}

// tcpRouteSpec returns the parent and backend references of a TCPRoute of
// either version.
func tcpRouteSpec(obj client.Object) ([]gwv1.ParentReference, []gwv1.BackendRef) {
	var backends []gwv1.BackendRef
	switch route := obj.(type) {
	case *gwv1.TCPRoute:
		for _, rule := range route.Spec.Rules {
			backends = append(backends, rule.BackendRefs...)
		}
		return route.Spec.ParentRefs, backends
	case *gwv1alpha2.TCPRoute:
		for _, rule := range route.Spec.Rules {
			backends = append(backends, rule.BackendRefs...)
		}
		return route.Spec.ParentRefs, backends
	}
	return nil, nil
}

// nolint:gocyclo
func (r *TCPRouteReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := ctrl.Log.WithName("TCPRoute").WithValues("namespace", req.Namespace, "name", req.Name)

	tr := r.newRoute()
	err := r.Get(ctx, req.NamespacedName, tr)
	if err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	sp := patch.NewSerialPatcher(tr, r.Client)

	if !tr.GetDeletionTimestamp().IsZero() {
		return r.reconcileDelete(ctx, sp, tr)
	}

	parents, backends := tcpRouteSpec(tr)
	for _, parent := range parents {
		gw, err := gatewayutil.GetParentGateway(ctx, r.Client, parent, tr.GetNamespace(), GatewayControllerName)
		if err != nil {
			return ctrl.Result{}, err
		}
		if gw == nil {
			continue
		}
		if !meta.IsStatusConditionTrue(gw.Status.Conditions, string(gwv1.GatewayConditionProgrammed)) {
			logger.Info("gateway is not ready", "name", gw.ObjectMeta.Name)
			continue
		}
		netRouter, err := gatewayutil.GetGatewayNetworkRouter(ctx, r.Client, gw)
		if err != nil {
			return ctrl.Result{}, err
		}

		controllerutil.AddFinalizer(tr, k8sutil.Finalizer("tcproute"))
		err = sp.Patch(ctx, tr)
		if err != nil {
			return ctrl.Result{}, err
		}

		// Create network resources.
		svcIdx := map[string]corev1.Service{}
		for _, ref := range backends {
			key := client.ObjectKey{Namespace: tr.GetNamespace(), Name: string(ref.Name)}
			var svc corev1.Service
			err := r.Client.Get(ctx, key, &svc)
			if err != nil {
				return ctrl.Result{}, err
			}
			svcIdx[svc.Name] = svc
		}

		for _, svc := range svcIdx {
			controllerRef, err := k8sutil.ControllerReference(&svc, r.Scheme())
			if err != nil {
				return ctrl.Result{}, err
			}
			controllerRef = controllerRef.WithBlockOwnerDeletion(false)
			ownerRef, err := k8sutil.OwnerReference(tr, r.Scheme())
			if err != nil {
				return ctrl.Result{}, err
			}
			netResourceAC := nbv1alpha1ac.NetworkResource(svc.Name, svc.Namespace).
				WithOwnerReferences(controllerRef, ownerRef).
				WithSpec(
					nbv1alpha1ac.NetworkResourceSpec().
						WithNetworkRouterRef(nbv1alpha1ac.CrossNamespaceReference().WithName(netRouter.Name).WithNamespace(netRouter.Namespace)).
						WithServiceRef(corev1.LocalObjectReference{Name: svc.Name}),
				)
			err = r.Client.Apply(ctx, netResourceAC, client.ForceOwnership)
			if err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	return ctrl.Result{}, nil
}

func (r *TCPRouteReconciler) reconcileDelete(ctx context.Context, sp *patch.SerialPatcher, tr client.Object) (ctrl.Result, error) {
	parents, backends := tcpRouteSpec(tr)
	for _, parent := range parents {
		gw, err := gatewayutil.GetParentGateway(ctx, r.Client, parent, tr.GetNamespace(), GatewayControllerName)
		if err != nil {
			return ctrl.Result{}, err
		}
		if gw == nil {
			continue
		}

		// Remove the resource from the resource.
		svcIdx := map[string]corev1.Service{}
		for _, ref := range backends {
			key := client.ObjectKey{Namespace: tr.GetNamespace(), Name: string(ref.Name)}
			var svc corev1.Service
			err := r.Client.Get(ctx, key, &svc)
			if kerrors.IsNotFound(err) {
				continue
			}
			if err != nil {
				return ctrl.Result{}, err
			}
			svcIdx[svc.Name] = svc
		}
		for _, svc := range svcIdx {
			netResource := &nbv1alpha1.NetworkResource{
				ObjectMeta: metav1.ObjectMeta{
					Name:      svc.Name,
					Namespace: svc.Namespace,
				},
			}
			err = r.Client.Get(ctx, client.ObjectKeyFromObject(netResource), netResource)
			if err != nil {
				return ctrl.Result{}, err
			}
			err = controllerutil.RemoveOwnerReference(tr, netResource, r.Scheme())
			if err != nil {
				return ctrl.Result{}, err
			}

			if len(netResource.OwnerReferences) > 1 {
				err = r.Client.Update(ctx, netResource)
				if err != nil {
					return ctrl.Result{}, err
				}
			} else {
				// TODO: Precondition that nothing has changed.
				err := r.Client.Delete(ctx, netResource)
				if err != nil {
					return ctrl.Result{}, err
				}
			}
		}
	}

	controllerutil.RemoveFinalizer(tr, k8sutil.Finalizer("tcproute"))
	err := sp.Patch(ctx, tr)
	if err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// SetupWithManager sets up the controller with the Manager. A route is skipped
// while its Gateway is not programmed, so a change to a Gateway reconciles the
// routes that reference it.
func (r *TCPRouteReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(r.newRoute()).
		Watches(&gwv1.Gateway{}, handler.EnqueueRequestsFromMapFunc(r.routesForGateway)).
		Complete(r)
}

// routesForGateway returns a request for every TCPRoute that references the
// Gateway.
func (r *TCPRouteReconciler) routesForGateway(ctx context.Context, obj client.Object) []reconcile.Request {
	gw, ok := obj.(*gwv1.Gateway)
	if !ok {
		return nil
	}
	routes, err := r.listRoutes(ctx)
	if err != nil {
		ctrl.Log.WithName("TCPRoute").Error(err, "list routes for gateway", "namespace", gw.Namespace, "name", gw.Name)
		return nil
	}
	var reqs []reconcile.Request
	for _, route := range routes {
		parents, _ := tcpRouteSpec(route)
		if gatewayutil.ReferencesGateway(parents, route.GetNamespace(), gw) {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		}
	}
	return reqs
}

func (r *TCPRouteReconciler) listRoutes(ctx context.Context) ([]client.Object, error) {
	var list client.ObjectList = &gwv1.TCPRouteList{}
	if r.Version == gwv1alpha2.GroupVersion.Version {
		list = &gwv1alpha2.TCPRouteList{}
	}
	if err := r.List(ctx, list); err != nil {
		return nil, err
	}
	items, err := meta.ExtractList(list)
	if err != nil {
		return nil, err
	}
	routes := make([]client.Object, 0, len(items))
	for _, item := range items {
		route, ok := item.(client.Object)
		if !ok {
			return nil, fmt.Errorf("unexpected list item %T", item)
		}
		routes = append(routes, route)
	}
	return routes, nil
}
