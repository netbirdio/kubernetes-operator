// SPDX-License-Identifier: BSD-3-Clause

//go:build e2e

package e2e

import (
	"fmt"
	"testing"

	"github.com/go-openapi/testify/v2/assert"
	"github.com/go-openapi/testify/v2/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	nbv1alpha1 "github.com/netbirdio/kubernetes-operator/api/v1alpha1"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

// TestPolicy grants access with a Policy and checks it the way a user would see
// it: a peer outside the cluster reaches a network resource in a group no other
// policy covers only while a Policy from the peer's group to that group is
// enabled, and deleting the Policy deletes it on the server.
func TestPolicy(t *testing.T) {
	t.Parallel()
	e := requireEnv(t)
	fx := e.requireNetworkFixtures(t)
	ns := e.createNamespace(t, "policy")
	router := e.createRouter(t, ns, 1)
	svc := e.createBackend(t, ns, "web")

	group := &nbv1alpha1.Group{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: ns},
		Spec:       nbv1alpha1.GroupSpec{Name: "e2e-" + ns},
	}
	require.NoError(t, e.k8s.Create(t.Context(), group))
	e.waitReady(t, group)
	groupRef := nbv1alpha1.GroupReference{LocalRef: &corev1.LocalObjectReference{Name: group.Name}}

	res := resourceFor(ns, router, svc)
	res.Spec.Groups = []nbv1alpha1.GroupReference{groupRef}
	require.NoError(t, e.k8s.Create(t.Context(), res))
	e.waitReady(t, res)
	url := fmt.Sprintf("http://%s/hostname", resourceFQDN(svc.Name, ns))
	requireUnreachable(t, fx.laptop, url)

	policy := &nbv1alpha1.Policy{
		ObjectMeta: metav1.ObjectMeta{Name: "clients-to-web", Namespace: ns},
		Spec: nbv1alpha1.PolicySpec{
			Name:              "e2e-clients-to-" + ns,
			SourceGroups:      []nbv1alpha1.GroupReference{{Name: new(clientsGroup)}},
			DestinationGroups: []nbv1alpha1.GroupReference{groupRef},
			Protocol:          "tcp",
			Ports:             []int32{backendServicePort},
		},
	}
	require.NoError(t, e.k8s.Create(t.Context(), policy))
	e.waitReady(t, policy)
	policyID := policy.Status.PolicyID

	nbPolicy, err := e.nb.Policies.Get(t.Context(), policyID)
	require.NoError(t, err)
	assert.EqualT(t, policy.Spec.Name, nbPolicy.Name, "policy name")
	assert.TrueT(t, nbPolicy.Enabled, "policy enabled")
	require.Len(t, nbPolicy.Rules, 1, "policy rules")
	rule := nbPolicy.Rules[0]
	assert.EqualT(t, api.PolicyRuleProtocolTcp, rule.Protocol, "rule protocol")
	require.NotNil(t, rule.Ports, "rule ports")
	assert.Equal(t, []string{fmt.Sprint(backendServicePort)}, *rule.Ports, "rule ports")
	require.NotNil(t, rule.Sources, "rule sources")
	assert.Equal(t, []string{fx.clientsGroupID}, groupIDs(*rule.Sources), "rule sources")
	require.NotNil(t, rule.Destinations, "rule destinations")
	assert.Equal(t, []string{group.Status.GroupID}, groupIDs(*rule.Destinations), "rule destinations")
	requireReachable(t, fx.laptop, url, svc.Name+"-")

	// A port range has to reach the server as a range, in place of the port, and
	// keep the access.
	require.NoError(t, e.k8s.Get(t.Context(), client.ObjectKeyFromObject(policy), policy))
	policy.Spec.Ports = nil
	policy.Spec.PortRanges = []nbv1alpha1.PortRange{{Start: backendServicePort - 1, End: backendServicePort + 1}}
	require.NoError(t, e.k8s.Update(t.Context(), policy))
	e.waitReady(t, policy)
	assert.EqualT(t, policyID, policy.Status.PolicyID, "switching to a port range recreated the policy")
	nbPolicy, err = e.nb.Policies.Get(t.Context(), policyID)
	require.NoError(t, err)
	require.Len(t, nbPolicy.Rules, 1, "policy rules")
	rule = nbPolicy.Rules[0]
	assert.True(t, rule.Ports == nil || len(*rule.Ports) == 0, "rule ports")
	require.NotNil(t, rule.PortRanges, "rule port ranges")
	assert.Equal(t, []api.RulePortRange{{Start: backendServicePort - 1, End: backendServicePort + 1}}, *rule.PortRanges, "rule port ranges")
	requireReachable(t, fx.laptop, url, svc.Name+"-")

	// Disabling the policy has to cut the peer off without the policy being
	// recreated.
	require.NoError(t, e.k8s.Get(t.Context(), client.ObjectKeyFromObject(policy), policy))
	policy.Spec.Enabled = new(false)
	require.NoError(t, e.k8s.Update(t.Context(), policy))
	e.waitReady(t, policy)
	assert.EqualT(t, policyID, policy.Status.PolicyID, "disabling the policy recreated it")
	requireUnreachable(t, fx.laptop, url)

	require.NoError(t, e.k8s.Delete(t.Context(), policy))
	e.waitGone(t, policy)
	requireGone(t, "policy", policyID, e.nb.Policies.Get)
}

// TestPolicyAdopt adopts a policy created outside the cluster, as when a script
// created the account's policies before the operator: the Policy brings it to its
// spec instead of creating a second one, and deleting the Policy deletes it. Both
// the policy and the Policy stay disabled, so the test grants no access to the
// tests that run next to it.
func TestPolicyAdopt(t *testing.T) {
	t.Parallel()
	e := requireEnv(t)
	fx := e.requireNetworkFixtures(t)
	ns := e.createNamespace(t, "policy-adopt")

	name := "e2e-adopt-" + ns
	existing, err := e.nb.Policies.Create(t.Context(), api.PostApiPoliciesJSONRequestBody{
		Name:    name,
		Enabled: false,
		Rules: []api.PolicyRuleUpdate{
			{
				Name:         name,
				Enabled:      false,
				Action:       api.PolicyRuleUpdateActionAccept,
				Protocol:     api.PolicyRuleUpdateProtocolTcp,
				Ports:        &[]string{"22"},
				Sources:      &[]string{fx.clientsGroupID},
				Destinations: &[]string{fx.clientsGroupID},
			},
		},
	})
	require.NoError(t, err)

	policy := &nbv1alpha1.Policy{
		ObjectMeta: metav1.ObjectMeta{Name: "adopted", Namespace: ns},
		Spec: nbv1alpha1.PolicySpec{
			Name:              name,
			Enabled:           new(false),
			SourceGroups:      []nbv1alpha1.GroupReference{{Name: new(clientsGroup)}},
			DestinationGroups: []nbv1alpha1.GroupReference{{Name: new(clientsGroup)}},
			Protocol:          "udp",
			Ports:             []int32{53},
		},
	}
	require.NoError(t, e.k8s.Create(t.Context(), policy))
	e.waitReady(t, policy)
	assert.EqualT(t, *existing.Id, policy.Status.PolicyID, "the Policy adopted the existing policy")

	nbPolicy, err := e.nb.Policies.Get(t.Context(), *existing.Id)
	require.NoError(t, err)
	require.Len(t, nbPolicy.Rules, 1, "policy rules")
	assert.EqualT(t, api.PolicyRuleProtocolUdp, nbPolicy.Rules[0].Protocol, "the adopted policy is brought to the spec")
	policies, err := e.nb.Policies.List(t.Context())
	require.NoError(t, err)
	count := 0
	for _, p := range policies {
		if p.Name == name {
			count++
		}
	}
	assert.EqualT(t, 1, count, "no second policy with the name was created")

	require.NoError(t, e.k8s.Delete(t.Context(), policy))
	e.waitGone(t, policy)
	requireGone(t, "policy", *existing.Id, e.nb.Policies.Get)
}
