// SPDX-License-Identifier: BSD-3-Clause

package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/fluxcd/pkg/runtime/conditions"
	"github.com/fluxcd/pkg/runtime/patch"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"

	nbv1 "github.com/netbirdio/kubernetes-operator/api/v1"
	nbv1alpha1 "github.com/netbirdio/kubernetes-operator/api/v1alpha1"
	"github.com/netbirdio/kubernetes-operator/internal/k8sutil"
	"github.com/netbirdio/kubernetes-operator/internal/netbirdutil"
)

// PolicyReconciler reconciles a Policy object into a Netbird policy with a single rule.
type PolicyReconciler struct {
	client.Client
	// APIReader reads Policy resources straight from the API server when deciding
	// whether another Policy owns a Netbird policy, so that a Policy that has just taken
	// a policy is seen even before the cache catches up with its status.
	APIReader client.Reader

	Netbird *netbird.Client
}

// +kubebuilder:rbac:groups=netbird.io,resources=policies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=netbird.io,resources=policies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=netbird.io,resources=policies/finalizers,verbs=update

// Reconcile creates, adopts or updates the Netbird policy for a Policy, and deletes it
// when the Policy is deleted.
//
// The Policy is read from the API server, not the cache. A Policy that changes while it
// is being reconciled is reconciled again at once, and the cache may not have the status
// that the first pass just wrote: without the policy id, a deletion would leave the
// policy in Netbird and a rename would create a second one.
func (r *PolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	policy := &nbv1alpha1.Policy{}
	err := r.APIReader.Get(ctx, req.NamespacedName, policy)
	if err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	sp := patch.NewSerialPatcher(policy, r.Client)

	if !policy.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, sp, policy)
	}

	sourceIDs, err := netbirdutil.GetGroupIDs(ctx, r.Client, r.Netbird, policy.Spec.SourceGroups, policy.Namespace)
	if err != nil {
		return ctrl.Result{}, r.markNotReady(ctx, sp, policy, nbv1alpha1.DependencyReason, "Cannot resolve the source groups", err)
	}
	destinationIDs, err := netbirdutil.GetGroupIDs(ctx, r.Client, r.Netbird, policy.Spec.DestinationGroups, policy.Namespace)
	if err != nil {
		return ctrl.Result{}, r.markNotReady(ctx, sp, policy, nbv1alpha1.DependencyReason, "Cannot resolve the destination groups", err)
	}

	controllerutil.AddFinalizer(policy, k8sutil.Finalizer("policy"))
	err = sp.Patch(ctx, policy)
	if err != nil {
		return ctrl.Result{}, err
	}

	policyReq := policyRequest(policy, sourceIDs, destinationIDs)
	policyID, err := func() (string, error) {
		if policy.Status.PolicyID != "" {
			policyResp, err := r.Netbird.Policies.Get(ctx, policy.Status.PolicyID)
			if err != nil && !netbird.IsNotFound(err) {
				return "", err
			}
			if err == nil {
				// An update that changes the policy makes Netbird push a new network map
				// to the peers it affects, and even one that changes nothing is written
				// to the activity log, so a policy that already matches is left alone.
				if policyMatches(policyResp, policyReq) {
					return policy.Status.PolicyID, nil
				}
				// A rename must not give the policy a name another one already has:
				// the operator could then neither adopt that policy nor tell the two
				// apart.
				if policyResp.Name != policyReq.Name {
					err := r.checkNameFree(ctx, policy.Spec.Name, policy.Status.PolicyID)
					if err != nil {
						return "", err
					}
				}
				resp, err := r.Netbird.Policies.Update(ctx, policy.Status.PolicyID, api.PolicyCreate(policyReq))
				if err != nil && !netbird.IsNotFound(err) {
					return "", err
				}
				if err == nil {
					return *resp.Id, nil
				}
			}
		}
		// A policy that already exists under this name, created by hand, by a script or
		// by this resource before its status was lost, is adopted rather than duplicated.
		existing, err := r.adoptablePolicy(ctx, policy)
		if err != nil {
			return "", err
		}
		if existing != nil {
			// The id is recorded before the policy is touched. Deletion only deletes the
			// policy the status records, so a Policy deleted right after this point still
			// deletes the policy it took over, and one deleted before it leaves alone a
			// policy it never changed. If the write fails the id is taken back, so that
			// the write that reports the failure does not record it instead.
			previousID := policy.Status.PolicyID
			policy.Status.PolicyID = *existing.Id
			err := sp.Patch(ctx, policy)
			if err != nil {
				policy.Status.PolicyID = previousID
				return "", err
			}
			if !policyMatches(existing, policyReq) {
				_, err := r.Netbird.Policies.Update(ctx, *existing.Id, api.PolicyCreate(policyReq))
				if err != nil {
					return "", err
				}
			}
			return *existing.Id, nil
		}
		resp, err := r.Netbird.Policies.Create(ctx, policyReq)
		if err != nil {
			return "", err
		}
		return *resp.Id, nil
	}()
	var conflict *nameConflictError
	if errors.As(err, &conflict) {
		// Retrying does not help until the spec or the other policy changes, so this
		// generation counts as observed and the Policy waits for the resync.
		conditions.MarkFalse(policy, nbv1alpha1.ReadyCondition, nbv1alpha1.ConflictReason, "%s", conflict.Error())
		err = sp.Patch(ctx, policy, patch.WithStatusObservedGeneration{})
		if err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: 15 * time.Minute}, nil
	}
	if err != nil {
		return ctrl.Result{}, r.markNotReady(ctx, sp, policy, nbv1alpha1.FailedReason, "Cannot reconcile the Netbird policy", err)
	}
	// A new id is stored on its own before Ready=True. The patcher writes the conditions
	// before the other status fields, so one write for both could leave Ready=True
	// stored without the id of the policy it refers to.
	if policy.Status.PolicyID != policyID {
		policy.Status.PolicyID = policyID
		err = sp.Patch(ctx, policy)
		if err != nil {
			return ctrl.Result{}, err
		}
	}

	conditions.MarkTrue(policy, nbv1alpha1.ReadyCondition, nbv1alpha1.ReconciledReason, "")
	err = sp.Patch(ctx, policy, patch.WithStatusObservedGeneration{})
	if err != nil {
		return ctrl.Result{}, err
	}
	// Requeue to revert changes made to the policy outside the cluster.
	return ctrl.Result{RequeueAfter: 15 * time.Minute}, nil
}

// markNotReady sets Ready=False with the reason and a message that ends with err, and
// returns err so that the Policy is retried: it only reconciles on spec changes, so
// nothing else would. Any error while resolving the groups is a Dependency: a name
// Netbird does not know, a local Group that is missing or not ready yet, or Netbird not
// answering the lookup. A policy that Netbird does not let the operator read, create or
// update is Failed: without it, a Policy whose policy was deleted outside the cluster
// and cannot be created again would stay Ready, with the id of a policy that no longer
// exists.
func (r *PolicyReconciler) markNotReady(ctx context.Context, sp *patch.SerialPatcher, policy *nbv1alpha1.Policy, reason, message string, err error) error {
	conditions.MarkFalse(policy, nbv1alpha1.ReadyCondition, reason, "%s: %s", message, err)
	// If the condition cannot be written either, err still says what went wrong first.
	return errors.Join(err, sp.Patch(ctx, policy))
}

// reconcileDelete deletes the Netbird policy and removes the finalizer.
//
// Only the policy the status records is deleted, never one found by name: a policy with
// the Policy's name that the status does not hold may be one the Policy never adopted, and
// deleting it cannot be undone. This leaves one gap. Netbird assigns the id when it creates
// the policy, so a Policy that is deleted after its policy was created but before the
// status recorded the id, because the write failed or the operator stopped in between,
// leaves that policy in Netbird. Had the Policy stayed, its next reconcile would have
// adopted the policy by name.
func (r *PolicyReconciler) reconcileDelete(ctx context.Context, sp *patch.SerialPatcher, policy *nbv1alpha1.Policy) (ctrl.Result, error) {
	if policy.Status.PolicyID != "" {
		err := r.Netbird.Policies.Delete(ctx, policy.Status.PolicyID)
		if err != nil && !netbird.IsNotFound(err) {
			return ctrl.Result{}, err
		}
	}

	controllerutil.RemoveFinalizer(policy, k8sutil.Finalizer("policy"))
	err := sp.Patch(ctx, policy)
	if err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// nameConflictError reports why a Policy cannot take the Netbird policy name in its spec.
type nameConflictError struct {
	reason string
}

func (e *nameConflictError) Error() string {
	return e.reason
}

// checkNameFree returns a nameConflictError if a Netbird policy other than the one with
// id already has the name.
func (r *PolicyReconciler) checkNameFree(ctx context.Context, name, id string) error {
	policies, err := r.Netbird.Policies.List(ctx)
	if err != nil {
		return err
	}
	for _, p := range policies {
		if p.Name == name && (p.Id == nil || *p.Id != id) {
			return &nameConflictError{reason: fmt.Sprintf("Another Netbird policy is already named %q. Rename or delete it, or pick another name.", name)}
		}
	}
	return nil
}

// adoptablePolicy returns the Netbird policy with the Policy's name, or nil if there is
// none. Netbird does not enforce unique policy names, so a name that several policies
// share is a nameConflictError rather than a guess, and so is a policy that another Policy
// or an NBPolicy already holds in its status.
func (r *PolicyReconciler) adoptablePolicy(ctx context.Context, policy *nbv1alpha1.Policy) (*api.Policy, error) {
	policies, err := r.Netbird.Policies.List(ctx)
	if err != nil {
		return nil, err
	}
	var named []api.Policy
	for _, p := range policies {
		if p.Name == policy.Spec.Name && p.Id != nil {
			named = append(named, p)
		}
	}
	switch {
	case len(named) == 0:
		return nil, nil
	case len(named) > 1:
		return nil, &nameConflictError{reason: fmt.Sprintf("%d Netbird policies are named %q. Rename or delete all but one so that this Policy can adopt it.", len(named), policy.Spec.Name)}
	}
	owner, err := r.ownerOf(ctx, policy, *named[0].Id)
	if err != nil {
		return nil, err
	}
	if owner != "" {
		return nil, &nameConflictError{reason: fmt.Sprintf("A Netbird policy with this name already belongs to %s.", owner)}
	}
	return &named[0], nil
}

// ownerOf names the resource whose status holds the Netbird policy id: another Policy, or
// an NBPolicy of the deprecated v1 API, whose controller runs in the same manager and
// would be left pointing at a policy the Policy may change or delete. It returns "" if
// there is none. It reads from the API server rather than the cache: Policies are
// reconciled one at a time, so every status written by an earlier reconcile is visible,
// and two Policies cannot both take the same policy. An NBPolicy records its policies
// only after it has created them, so one it has just created is not known as owned yet.
func (r *PolicyReconciler) ownerOf(ctx context.Context, policy *nbv1alpha1.Policy, id string) (string, error) {
	policies := &nbv1alpha1.PolicyList{}
	err := r.APIReader.List(ctx, policies)
	if err != nil {
		return "", err
	}
	for i := range policies.Items {
		other := &policies.Items[i]
		if other.UID != policy.UID && other.Status.PolicyID == id {
			return fmt.Sprintf("Policy %s", client.ObjectKeyFromObject(other)), nil
		}
	}
	nbPolicies := &nbv1.NBPolicyList{}
	err = r.APIReader.List(ctx, nbPolicies)
	if err != nil {
		return "", err
	}
	for i := range nbPolicies.Items {
		other := &nbPolicies.Items[i]
		for _, otherID := range []*string{other.Status.TCPPolicyID, other.Status.UDPPolicyID} {
			if otherID != nil && *otherID == id {
				return fmt.Sprintf("NBPolicy %s", other.Name), nil
			}
		}
	}
	return "", nil
}

// policyRequest builds the Netbird policy for the spec, with its single rule named
// after the policy. A group listed twice, by name and by local Group for example, is
// sent once: Netbird returns the rule's source groups without duplicates, so the policy
// would otherwise never match the spec and be updated on every resync.
func policyRequest(policy *nbv1alpha1.Policy, sourceIDs, destinationIDs []string) api.PolicyUpdate {
	sourceIDs = uniqueIDs(sourceIDs)
	destinationIDs = uniqueIDs(destinationIDs)
	enabled := policy.Spec.Enabled == nil || *policy.Spec.Enabled
	action := cmp.Or(policy.Spec.Action, string(api.PolicyRuleUpdateActionAccept))
	protocol := cmp.Or(policy.Spec.Protocol, string(api.PolicyRuleUpdateProtocolAll))

	rule := api.PolicyRuleUpdate{
		Name:          policy.Spec.Name,
		Enabled:       enabled,
		Action:        api.PolicyRuleUpdateAction(action),
		Bidirectional: policy.Spec.Bidirectional,
		Protocol:      api.PolicyRuleUpdateProtocol(protocol),
		Sources:       &sourceIDs,
		Destinations:  &destinationIDs,
	}
	if len(policy.Spec.Ports) > 0 {
		ports := make([]string, 0, len(policy.Spec.Ports))
		for _, port := range policy.Spec.Ports {
			ports = append(ports, strconv.Itoa(int(port)))
		}
		rule.Ports = &ports
	}
	if len(policy.Spec.PortRanges) > 0 {
		portRanges := make([]api.RulePortRange, 0, len(policy.Spec.PortRanges))
		for _, portRange := range policy.Spec.PortRanges {
			portRanges = append(portRanges, api.RulePortRange{Start: int(portRange.Start), End: int(portRange.End)})
		}
		rule.PortRanges = &portRanges
	}

	req := api.PolicyUpdate{
		Name:    policy.Spec.Name,
		Enabled: enabled,
		Rules:   []api.PolicyRuleUpdate{rule},
	}
	if policy.Spec.Description != "" {
		req.Description = new(policy.Spec.Description)
	}
	return req
}

// policyMatches reports whether the Netbird policy already is what the request asks for.
// Group order and the way ports are written (a port or a range of one) do not count.
func policyMatches(policy *api.Policy, req api.PolicyUpdate) bool {
	if policy.Name != req.Name || policy.Enabled != req.Enabled || deref(policy.Description) != deref(req.Description) {
		return false
	}
	if len(policy.Rules) != 1 || len(req.Rules) != 1 {
		return false
	}
	got, want := policy.Rules[0], req.Rules[0]
	return got.Name == want.Name &&
		got.Enabled == want.Enabled &&
		string(got.Action) == string(want.Action) &&
		got.Bidirectional == want.Bidirectional &&
		string(got.Protocol) == string(want.Protocol) &&
		slices.Equal(groupIDs(got.Sources), sortedIDs(want.Sources)) &&
		slices.Equal(groupIDs(got.Destinations), sortedIDs(want.Destinations)) &&
		slices.Equal(portRanges(got.Ports, got.PortRanges), portRanges(want.Ports, want.PortRanges))
}

// deref returns the string s points to, or "" if s is nil.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// groupIDs returns the sorted IDs of the groups.
func groupIDs(groups *[]api.GroupMinimum) []string {
	ids := []string{}
	if groups != nil {
		for _, g := range *groups {
			ids = append(ids, g.Id)
		}
	}
	slices.Sort(ids)
	return ids
}

// uniqueIDs returns a sorted copy of the IDs without duplicates.
func uniqueIDs(ids []string) []string {
	unique := slices.Clone(ids)
	slices.Sort(unique)
	return slices.Compact(unique)
}

// sortedIDs returns a sorted copy of the IDs.
func sortedIDs(ids *[]string) []string {
	sorted := []string{}
	if ids != nil {
		sorted = append(sorted, *ids...)
	}
	slices.Sort(sorted)
	return sorted
}

// portRanges merges ports and port ranges into a sorted list of ranges, a port being a
// range of one.
func portRanges(ports *[]string, ranges *[]api.RulePortRange) []api.RulePortRange {
	merged := []api.RulePortRange{}
	if ports != nil {
		for _, p := range *ports {
			port, err := strconv.Atoi(p)
			if err != nil {
				continue
			}
			merged = append(merged, api.RulePortRange{Start: port, End: port})
		}
	}
	if ranges != nil {
		merged = append(merged, *ranges...)
	}
	slices.SortFunc(merged, func(a, b api.RulePortRange) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.End, b.End))
	})
	return slices.Compact(merged)
}

// SetupWithManager sets up the controller with the Manager.
func (r *PolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// Status updates do not change the generation, so they never trigger a new pass.
	return ctrl.NewControllerManagedBy(mgr).
		For(&nbv1alpha1.Policy{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Complete(r)
}
