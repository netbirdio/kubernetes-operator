// SPDX-License-Identifier: BSD-3-Clause

package controller

import (
	"bytes"
	"context"
	"errors"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"

	nbv1alpha1 "github.com/netbirdio/kubernetes-operator/api/v1alpha1"
	"github.com/netbirdio/kubernetes-operator/internal/netbirdmock"
)

var _ = Describe("Policy Controller", func() {
	Context("When reconciling a resource", func() {
		ctx := context.Background()

		var policyRec *PolicyReconciler
		var nbRecorder *netbirdmock.Recorder
		var nn client.ObjectKey
		var sourceID, destinationID string

		BeforeEach(func() {
			var nbClient *netbird.Client
			nbClient, nbRecorder = netbirdmock.RecordingClient()
			policyRec = &PolicyReconciler{
				Client:  k8sClient,
				Netbird: nbClient,
			}

			source, err := policyRec.Netbird.Groups.Create(ctx, api.GroupRequest{Name: "developers"})
			Expect(err).NotTo(HaveOccurred())
			sourceID = source.Id
			destination, err := policyRec.Netbird.Groups.Create(ctx, api.GroupRequest{Name: "services"})
			Expect(err).NotTo(HaveOccurred())
			destinationID = destination.Id

			// Envtest never finishes deleting a namespace, so every spec gets its own.
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					GenerateName: "policy-",
				},
			}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			nn = client.ObjectKey{
				Name:      "test-resource",
				Namespace: ns.Name,
			}
		})

		newPolicy := func() *nbv1alpha1.Policy {
			return &nbv1alpha1.Policy{
				ObjectMeta: metav1.ObjectMeta{
					Name:      nn.Name,
					Namespace: nn.Namespace,
				},
				Spec: nbv1alpha1.PolicySpec{
					Name:              "developers-to-services",
					SourceGroups:      []nbv1alpha1.GroupReference{{Name: new("developers")}},
					DestinationGroups: []nbv1alpha1.GroupReference{{ID: new(destinationID)}},
					Protocol:          "tcp",
					Ports:             []int32{443},
				},
			}
		}

		// outsideRule is a rule as someone would write it in the dashboard, which differs
		// from the one the spec of newPolicy asks for.
		outsideRule := func() []api.PolicyRuleUpdate {
			return []api.PolicyRuleUpdate{{
				Name:         "by hand",
				Enabled:      true,
				Action:       api.PolicyRuleUpdateActionAccept,
				Protocol:     api.PolicyRuleUpdateProtocolUdp,
				Sources:      &[]string{sourceID},
				Destinations: &[]string{destinationID},
			}}
		}

		reconcilePolicy := func(policy *nbv1alpha1.Policy) {
			_, err := policyRec.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, nn, policy)).To(Succeed())
		}

		It("creates a policy with one rule between the groups", func() {
			policy := newPolicy()
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)

			Expect(meta.IsStatusConditionTrue(policy.Status.Conditions, nbv1alpha1.ReadyCondition)).To(BeTrue())
			Expect(policy.Status.ObservedGeneration).To(Equal(policy.Generation))
			resp, err := policyRec.Netbird.Policies.Get(ctx, policy.Status.PolicyID)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.Name).To(Equal("developers-to-services"))
			Expect(resp.Enabled).To(BeTrue())
			Expect(resp.Rules).To(HaveLen(1))
			rule := resp.Rules[0]
			Expect(rule.Action).To(Equal(api.PolicyRuleActionAccept))
			Expect(rule.Protocol).To(Equal(api.PolicyRuleProtocolTcp))
			Expect(*rule.Ports).To(Equal([]string{"443"}))
			Expect(rule.PortRanges).To(BeNil())
			Expect(*rule.Sources).To(Equal([]api.GroupMinimum{{Id: sourceID}}))
			Expect(*rule.Destinations).To(Equal([]api.GroupMinimum{{Id: destinationID}}))
		})

		It("updates the policy only when it differs from the spec", func() {
			policy := newPolicy()
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)

			By("leaving a policy that already matches untouched")
			reconcilePolicy(policy)
			reconcilePolicy(policy)
			Expect(nbRecorder.Count("PUT /api/policies/{id}")).To(Equal(0))

			By("reverting a change made outside the cluster")
			resp, err := policyRec.Netbird.Policies.Get(ctx, policy.Status.PolicyID)
			Expect(err).NotTo(HaveOccurred())
			_, err = policyRec.Netbird.Policies.Update(ctx, policy.Status.PolicyID, api.PolicyCreate{
				Name:    resp.Name,
				Enabled: false,
				Rules:   outsideRule(),
			})
			Expect(err).NotTo(HaveOccurred())
			reconcilePolicy(policy)
			// The outside change above and the update that reverts it.
			Expect(nbRecorder.Count("PUT /api/policies/{id}")).To(Equal(2))
			resp, err = policyRec.Netbird.Policies.Get(ctx, policy.Status.PolicyID)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.Enabled).To(BeTrue())
			Expect(resp.Rules).To(HaveLen(1))
			Expect(resp.Rules[0].Protocol).To(Equal(api.PolicyRuleProtocolTcp))
			Expect(*resp.Rules[0].Ports).To(Equal([]string{"443"}))

			By("leaving a policy alone that only differs in how the spec is written")
			nbRecorder.Reset()
			policy.Spec.SourceGroups = []nbv1alpha1.GroupReference{{Name: new("services")}, {Name: new("developers")}}
			policy.Spec.DestinationGroups = []nbv1alpha1.GroupReference{{Name: new("developers")}, {ID: new(destinationID)}}
			Expect(k8sClient.Update(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)
			Expect(nbRecorder.Count("PUT /api/policies/{id}")).To(Equal(1), "the new groups are sent")
			policy.Spec.SourceGroups = []nbv1alpha1.GroupReference{{Name: new("developers")}, {Name: new("services")}}
			policy.Spec.DestinationGroups = []nbv1alpha1.GroupReference{{ID: new(destinationID)}, {Name: new("developers")}}
			policy.Spec.Ports = nil
			policy.Spec.PortRanges = []nbv1alpha1.PortRange{{Start: 443, End: 443}}
			Expect(k8sClient.Update(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)
			Expect(nbRecorder.Count("PUT /api/policies/{id}")).To(Equal(1), "group order and a range of one port change nothing")

			By("applying a change of the spec")
			policy.Spec.Ports = nil
			policy.Spec.PortRanges = []nbv1alpha1.PortRange{{Start: 8000, End: 8080}}
			Expect(k8sClient.Update(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)
			resp, err = policyRec.Netbird.Policies.Get(ctx, policy.Status.PolicyID)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.Rules[0].Ports).To(BeNil())
			Expect(*resp.Rules[0].PortRanges).To(Equal([]api.RulePortRange{{Start: 8000, End: 8080}}))

			policy.Spec.Protocol = "all"
			policy.Spec.PortRanges = nil
			Expect(k8sClient.Update(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)
			resp, err = policyRec.Netbird.Policies.Get(ctx, policy.Status.PolicyID)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.Rules[0].Protocol).To(Equal(api.PolicyRuleProtocolAll))
			Expect(resp.Rules[0].PortRanges).To(BeNil())
		})

		It("sends a group listed twice only once", func() {
			policy := newPolicy()
			policy.Spec.SourceGroups = append(policy.Spec.SourceGroups, nbv1alpha1.GroupReference{ID: new(sourceID)})
			policy.Spec.DestinationGroups = append(policy.Spec.DestinationGroups, nbv1alpha1.GroupReference{Name: new("services")})
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)

			resp, err := policyRec.Netbird.Policies.Get(ctx, policy.Status.PolicyID)
			Expect(err).NotTo(HaveOccurred())
			Expect(*resp.Rules[0].Sources).To(Equal([]api.GroupMinimum{{Id: sourceID}}))
			Expect(*resp.Rules[0].Destinations).To(Equal([]api.GroupMinimum{{Id: destinationID}}))

			reconcilePolicy(policy)
			Expect(nbRecorder.Count("PUT /api/policies/{id}")).To(Equal(0))
		})

		It("reports groups it cannot resolve", func() {
			policy := newPolicy()
			policy.Spec.DestinationGroups = []nbv1alpha1.GroupReference{{LocalRef: &corev1.LocalObjectReference{Name: "missing"}}}
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())

			_, err := policyRec.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).To(HaveOccurred(), "the Policy is retried")
			Expect(k8sClient.Get(ctx, nn, policy)).To(Succeed())
			ready := meta.FindStatusCondition(policy.Status.Conditions, nbv1alpha1.ReadyCondition)
			Expect(ready).NotTo(BeNil())
			Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			Expect(ready.Reason).To(Equal(nbv1alpha1.DependencyReason))
			Expect(ready.Message).To(ContainSubstring("destination groups"))
			Expect(policy.Status.PolicyID).To(BeEmpty())
			Expect(nbRecorder.Count("POST /api/policies")).To(Equal(0))
		})

		It("reports a policy it cannot reconcile in Netbird", func() {
			// Local Groups resolve without the management API, so that only the calls
			// for the policy itself fail.
			for name, id := range map[string]string{"developers": sourceID, "services": destinationID} {
				group := &nbv1alpha1.Group{
					ObjectMeta: metav1.ObjectMeta{
						Name:      name,
						Namespace: nn.Namespace,
					},
					Spec: nbv1alpha1.GroupSpec{
						Name: name,
					},
				}
				Expect(k8sClient.Create(ctx, group)).To(Succeed())
				group.Status.GroupID = id
				Expect(k8sClient.Status().Update(ctx, group)).To(Succeed())
			}
			policy := newPolicy()
			policy.Spec.SourceGroups = []nbv1alpha1.GroupReference{{LocalRef: &corev1.LocalObjectReference{Name: "developers"}}}
			policy.Spec.DestinationGroups = []nbv1alpha1.GroupReference{{LocalRef: &corev1.LocalObjectReference{Name: "services"}}}
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)
			Expect(meta.IsStatusConditionTrue(policy.Status.Conditions, nbv1alpha1.ReadyCondition)).To(BeTrue())
			policyID := policy.Status.PolicyID
			observedGeneration := policy.Status.ObservedGeneration

			By("losing the management API")
			reachable := policyRec.Netbird
			policyRec.Netbird = netbird.New("http://127.0.0.1:1", "ABC")
			policy.Spec.Ports = []int32{8443}
			Expect(k8sClient.Update(ctx, policy)).To(Succeed())
			_, err := policyRec.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).To(HaveOccurred())
			Expect(k8sClient.Get(ctx, nn, policy)).To(Succeed())
			ready := meta.FindStatusCondition(policy.Status.Conditions, nbv1alpha1.ReadyCondition)
			Expect(ready).NotTo(BeNil())
			Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			Expect(ready.Reason).To(Equal(nbv1alpha1.FailedReason))
			Expect(ready.Message).To(HavePrefix("Cannot reconcile the Netbird policy: "))
			Expect(policy.Status.PolicyID).To(Equal(policyID))
			Expect(policy.Status.ObservedGeneration).To(Equal(observedGeneration), "the new spec is not reconciled yet")

			By("reaching it again")
			policyRec.Netbird = reachable
			reconcilePolicy(policy)
			Expect(meta.IsStatusConditionTrue(policy.Status.Conditions, nbv1alpha1.ReadyCondition)).To(BeTrue())
			Expect(policy.Status.ObservedGeneration).To(Equal(policy.Generation))
			resp, err := policyRec.Netbird.Policies.Get(ctx, policyID)
			Expect(err).NotTo(HaveOccurred())
			Expect(*resp.Rules[0].Ports).To(Equal([]string{"8443"}), "the spec that was pending is applied")
		})

		It("does not report ready before the policy id is stored", func() {
			policy := newPolicy()
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())

			// The patcher writes the conditions before the other status fields, so a
			// failed write of the id must not leave Ready=True stored without it.
			uncached, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			statusErr := errors.New("status patch failed")
			failed := false
			failing := &PolicyReconciler{
				Client: interceptor.NewClient(uncached, interceptor.Funcs{
					SubResourcePatch: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
						data, err := patch.Data(obj)
						if err != nil {
							return err
						}
						if !failed && bytes.Contains(data, []byte(`"policyID"`)) {
							failed = true
							return statusErr
						}
						return c.SubResource(subResourceName).Patch(ctx, obj, patch, opts...)
					},
				}),
				Netbird: policyRec.Netbird,
			}
			_, err = failing.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).To(MatchError(statusErr))
			Expect(failed).To(BeTrue())
			Expect(k8sClient.Get(ctx, nn, policy)).To(Succeed())
			Expect(policy.Status.PolicyID).To(BeEmpty())
			Expect(meta.IsStatusConditionTrue(policy.Status.Conditions, nbv1alpha1.ReadyCondition)).To(BeFalse())
		})

		It("recreates a policy deleted outside the cluster", func() {
			policy := newPolicy()
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)
			oldID := policy.Status.PolicyID

			Expect(policyRec.Netbird.Policies.Delete(ctx, oldID)).To(Succeed())
			reconcilePolicy(policy)
			Expect(policy.Status.PolicyID).NotTo(Equal(oldID))
			_, err := policyRec.Netbird.Policies.Get(ctx, policy.Status.PolicyID)
			Expect(err).NotTo(HaveOccurred())
		})

		It("deletes the policy with the resource", func() {
			policy := newPolicy()
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())
			reconcilePolicy(policy)
			policyID := policy.Status.PolicyID

			Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
			_, err := policyRec.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			Expect(kerrors.IsNotFound(k8sClient.Get(ctx, nn, policy))).To(BeTrue())
			_, err = policyRec.Netbird.Policies.Get(ctx, policyID)
			Expect(netbird.IsNotFound(err)).To(BeTrue())
		})

		It("rejects ports and port ranges without protocol tcp or udp", func() {
			policy := newPolicy()
			policy.Spec.Protocol = "all"
			err := k8sClient.Create(ctx, policy)
			Expect(err).To(MatchError(ContainSubstring("ports and portRanges require protocol tcp or udp")))

			policy = newPolicy()
			policy.Spec.Protocol = "all"
			policy.Spec.Ports = nil
			policy.Spec.PortRanges = []nbv1alpha1.PortRange{{Start: 8000, End: 9000}}
			err = k8sClient.Create(ctx, policy)
			Expect(err).To(MatchError(ContainSubstring("ports and portRanges require protocol tcp or udp")))
		})

		It("rejects a port range that ends before it starts", func() {
			policy := newPolicy()
			policy.Spec.Ports = nil
			policy.Spec.PortRanges = []nbv1alpha1.PortRange{{Start: 9000, End: 8000}}
			err := k8sClient.Create(ctx, policy)
			Expect(err).To(MatchError(ContainSubstring("start must not be greater than end")))
		})

		It("rejects a group with an empty name, id or local reference name", func() {
			policy := newPolicy()
			policy.Spec.SourceGroups = []nbv1alpha1.GroupReference{{Name: new("developers")}, {Name: new("")}}
			err := k8sClient.Create(ctx, policy)
			Expect(err).To(MatchError(ContainSubstring("name cannot be empty")))

			policy = newPolicy()
			policy.Spec.DestinationGroups = []nbv1alpha1.GroupReference{{ID: new("")}}
			err = k8sClient.Create(ctx, policy)
			Expect(err).To(MatchError(ContainSubstring("id cannot be empty")))

			policy = newPolicy()
			policy.Spec.SourceGroups = []nbv1alpha1.GroupReference{{LocalRef: &corev1.LocalObjectReference{}}}
			err = k8sClient.Create(ctx, policy)
			Expect(err).To(MatchError(ContainSubstring("localRef name cannot be empty")))
		})

		It("rejects ports together with port ranges, which Netbird refuses", func() {
			policy := newPolicy()
			policy.Spec.PortRanges = []nbv1alpha1.PortRange{{Start: 8000, End: 8080}}
			err := k8sClient.Create(ctx, policy)
			Expect(err).To(MatchError(ContainSubstring("ports and portRanges cannot both be set")))
		})

		It("accepts an empty ports list with protocol all", func() {
			policy := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": nbv1alpha1.GroupVersion.String(),
				"kind":       "Policy",
				"metadata":   map[string]any{"name": nn.Name, "namespace": nn.Namespace},
				"spec": map[string]any{
					"name":              "developers-to-services",
					"sourceGroups":      []any{map[string]any{"name": "developers"}},
					"destinationGroups": []any{map[string]any{"name": "services"}},
					"protocol":          "all",
					"ports":             []any{},
					"portRanges":        []any{},
				},
			}}
			Expect(k8sClient.Create(ctx, policy)).To(Succeed())
		})
	})
})
