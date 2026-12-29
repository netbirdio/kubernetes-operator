// SPDX-License-Identifier: BSD-3-Clause

package controller

import (
	"context"

	"github.com/fluxcd/pkg/runtime/patch"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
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

	// version is the TCPRoute API version to watch, v1 or v1alpha2.
	version string
}

func (r *TCPRouteReconciler) newRoute() client.Object {
	if r.version == gwv1alpha2.GroupVersion.Version {
		return &gwv1alpha2.TCPRoute{}
	}
	return &gwv1.TCPRoute{}
}

func (r *TCPRouteReconciler) newRouteList() client.ObjectList {
	if r.version == gwv1alpha2.GroupVersion.Version {
		return &gwv1alpha2.TCPRouteList{}
	}
	return &gwv1.TCPRouteList{}
}

// tcpRouteV1 returns a TCPRoute of either version as v1. It is for reading only,
// writes and owner references need the original object to keep its version.
func tcpRouteV1(obj client.Object) *gwv1.TCPRoute {
	switch route := obj.(type) {
	case *gwv1.TCPRoute:
		return route
	case *gwv1alpha2.TCPRoute:
		tr := &gwv1.TCPRoute{ObjectMeta: route.ObjectMeta}
		tr.Spec.CommonRouteSpec = route.Spec.CommonRouteSpec
		for _, rule := range route.Spec.Rules {
			tr.Spec.Rules = append(tr.Spec.Rules, gwv1.TCPRouteRule(rule))
		}
		return tr
	}
	return nil
}

// nolint:gocyclo
func (r *TCPRouteReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := ctrl.Log.WithName("TCPRoute").WithValues("namespace", req.Namespace, "name", req.Name)

	obj := r.newRoute()
	err := r.Get(ctx, req.NamespacedName, obj)
	if err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	sp := patch.NewSerialPatcher(obj, r.Client)
	tr := tcpRouteV1(obj)

	if !tr.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, sp, obj)
	}

	for _, parent := range tr.Spec.ParentRefs {
		gw, err := gatewayutil.GetParentGateway(ctx, r.Client, parent, tr.Namespace, GatewayControllerName)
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

		controllerutil.AddFinalizer(obj, k8sutil.Finalizer("tcproute"))
		err = sp.Patch(ctx, obj)
		if err != nil {
			return ctrl.Result{}, err
		}

		// Create network resources.
		svcIdx := map[string]corev1.Service{}
		for _, rule := range tr.Spec.Rules {
			for _, ref := range rule.BackendRefs {
				key := client.ObjectKey{Namespace: tr.Namespace, Name: string(ref.Name)}
				var svc corev1.Service
				err := r.Client.Get(ctx, key, &svc)
				if err != nil {
					return ctrl.Result{}, err
				}
				svcIdx[svc.Name] = svc
			}
		}

		for _, svc := range svcIdx {
			controllerRef, err := k8sutil.ControllerReference(&svc, r.Scheme())
			if err != nil {
				return ctrl.Result{}, err
			}
			controllerRef = controllerRef.WithBlockOwnerDeletion(false)
			ownerRef, err := k8sutil.OwnerReference(obj, r.Scheme())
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

func (r *TCPRouteReconciler) reconcileDelete(ctx context.Context, sp *patch.SerialPatcher, obj client.Object) (ctrl.Result, error) {
	tr := tcpRouteV1(obj)
	for _, parent := range tr.Spec.ParentRefs {
		gw, err := gatewayutil.GetParentGateway(ctx, r.Client, parent, tr.Namespace, GatewayControllerName)
		if err != nil {
			return ctrl.Result{}, err
		}
		if gw == nil {
			continue
		}

		// Remove the resource from the resource.
		svcIdx := map[string]corev1.Service{}
		for _, rule := range tr.Spec.Rules {
			for _, ref := range rule.BackendRefs {
				key := client.ObjectKey{Namespace: tr.Namespace, Name: string(ref.Name)}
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
			err = controllerutil.RemoveOwnerReference(obj, netResource, r.Scheme())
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

	controllerutil.RemoveFinalizer(obj, k8sutil.Finalizer("tcproute"))
	err := sp.Patch(ctx, obj)
	if err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// SetupWithManager sets up the controller with the Manager. A route is skipped
// while its Gateway is not programmed, so a change to a Gateway reconciles the
// routes that reference it. Watching a version that is not served stops the
// whole manager, so without TCPRoute in the cluster nothing is set up.
func (r *TCPRouteReconciler) SetupWithManager(mgr ctrl.Manager) error {
	version, err := gatewayutil.TCPRouteVersion(mgr.GetRESTMapper())
	if err != nil {
		return err
	}
	if version == "" {
		ctrl.Log.WithName("TCPRoute").Info("TCPRoute disabled, the cluster does not serve it")
		return nil
	}
	r.version = version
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
	routes := r.newRouteList()
	if err := r.List(ctx, routes); err != nil {
		ctrl.Log.WithName("TCPRoute").Error(err, "list routes for gateway", "namespace", gw.Namespace, "name", gw.Name)
		return nil
	}
	var reqs []reconcile.Request
	err := meta.EachListItem(routes, func(item runtime.Object) error {
		obj, ok := item.(client.Object)
		if !ok {
			return nil
		}
		route := tcpRouteV1(obj)
		if gatewayutil.ReferencesGateway(route.Spec.ParentRefs, route.Namespace, gw) {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		}
		return nil
	})
	if err != nil {
		ctrl.Log.WithName("TCPRoute").Error(err, "read routes for gateway", "namespace", gw.Namespace, "name", gw.Name)
		return nil
	}
	return reqs
}
