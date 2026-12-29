// SPDX-License-Identifier: BSD-3-Clause

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	netbird "github.com/netbirdio/netbird/shared/management/client/rest"
	"github.com/netbirdio/netbird/shared/management/http/api"

	nbv1alpha1 "github.com/netbirdio/kubernetes-operator/api/v1alpha1"
	"github.com/netbirdio/kubernetes-operator/internal/netbirdmock"
)

var _ = Describe("SetupKey Controller", func() {
	Context("When reconciling a resource", func() {
		ctx := context.Background()

		var controllerReconciler *SetupKeyReconciler
		var nbRecorder *netbirdmock.Recorder
		nn := client.ObjectKey{
			Name:      "test-resource",
			Namespace: "default",
		}

		BeforeEach(func() {
			var nbClient *netbird.Client
			nbClient, nbRecorder = netbirdmock.RecordingClient()
			controllerReconciler = &SetupKeyReconciler{
				Client:  k8sClient,
				Netbird: nbClient,
			}
		})

		AfterEach(func() {
			setupKey := &nbv1alpha1.SetupKey{}
			err := k8sClient.Get(ctx, nn, setupKey)
			if kerrors.IsNotFound(err) {
				return
			}
			Expect(err).ToNot(HaveOccurred())
			Expect(k8sClient.Delete(ctx, setupKey)).To(Succeed())
			_, err = controllerReconciler.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).ToNot(HaveOccurred())
		})

		It("creates a secret containing the setup key", func() {
			setupKey := &nbv1alpha1.SetupKey{
				ObjectMeta: metav1.ObjectMeta{
					Name:      nn.Name,
					Namespace: nn.Namespace,
				},
				Spec: nbv1alpha1.SetupKeySpec{
					Name: "test",
				},
			}
			Expect(k8sClient.Create(ctx, setupKey)).To(Succeed())
			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())

			err = k8sClient.Get(ctx, nn, setupKey)
			Expect(err).NotTo(HaveOccurred())
			Expect(setupKey.Status.ObservedGeneration).To(Equal(setupKey.Generation))
			Expect(setupKey.Status.SetupKeyID).NotTo(BeEmpty())

			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      setupKey.SecretName(),
					Namespace: "default",
				},
			}
			err = k8sClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)
			Expect(err).NotTo(HaveOccurred())

			resp, err := controllerReconciler.Netbird.SetupKeys.Get(ctx, setupKey.Status.SetupKeyID)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(secret.Data[SetupKeySecretKey])).To(Equal(resp.Key))
		})

		It("creates a new setup key when the secret is deleted", func() {
			setupKey := &nbv1alpha1.SetupKey{
				ObjectMeta: metav1.ObjectMeta{
					Name:      nn.Name,
					Namespace: nn.Namespace,
				},
				Spec: nbv1alpha1.SetupKeySpec{
					Name: "test",
				},
			}
			Expect(k8sClient.Create(ctx, setupKey)).To(Succeed())
			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())

			firstSetupKey := nbv1alpha1.SetupKey{}
			err = k8sClient.Get(ctx, nn, &firstSetupKey)
			Expect(err).NotTo(HaveOccurred())

			firstSecret := corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      firstSetupKey.SecretName(),
					Namespace: nn.Namespace,
				},
			}
			err = k8sClient.Get(ctx, client.ObjectKeyFromObject(&firstSecret), &firstSecret)
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Delete(ctx, &firstSecret)).To(Succeed())

			_, err = controllerReconciler.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			secondSetupKey := nbv1alpha1.SetupKey{}
			err = k8sClient.Get(ctx, nn, &secondSetupKey)
			Expect(err).NotTo(HaveOccurred())

			secondSecret := corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      secondSetupKey.SecretName(),
					Namespace: nn.Namespace,
				},
			}
			err = k8sClient.Get(ctx, client.ObjectKeyFromObject(&secondSecret), &secondSecret)
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Delete(ctx, &secondSecret)).To(Succeed())

			Expect(firstSetupKey.Status.SetupKeyID).ToNot(Equal(secondSetupKey.Status.SetupKeyID))
			Expect(firstSecret.Data[SetupKeySecretKey]).ToNot(BeEquivalentTo(secondSecret.Data[SetupKeySecretKey]))
		})

		createGroup := func(name string) string {
			group, err := controllerReconciler.Netbird.Groups.Create(ctx, api.GroupRequest{Name: name})
			Expect(err).NotTo(HaveOccurred())
			return group.Id
		}

		createSetupKey := func(groupIDs ...string) *nbv1alpha1.SetupKey {
			setupKey := &nbv1alpha1.SetupKey{
				ObjectMeta: metav1.ObjectMeta{
					Name:      nn.Name,
					Namespace: nn.Namespace,
				},
				Spec: nbv1alpha1.SetupKeySpec{
					Name: "test",
				},
			}
			for _, id := range groupIDs {
				setupKey.Spec.AutoGroups = append(setupKey.Spec.AutoGroups, nbv1alpha1.GroupReference{ID: &id})
			}
			Expect(k8sClient.Create(ctx, setupKey)).To(Succeed())
			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, nn, setupKey)).To(Succeed())
			Expect(setupKey.Status.SetupKeyID).NotTo(BeEmpty())
			return setupKey
		}

		It("does not update the setup key when nothing changed", func() {
			groupA, groupB := createGroup("a"), createGroup("b")
			setupKey := createSetupKey(groupA, groupB)

			// The order of the auto groups has no meaning.
			_, err := controllerReconciler.Netbird.SetupKeys.Update(ctx, setupKey.Status.SetupKeyID, api.SetupKeyRequest{
				AutoGroups: []string{groupB, groupA},
			})
			Expect(err).NotTo(HaveOccurred())

			// Updating setup keys needs a broader role than reading them, so the
			// periodic resync must leave unchanged keys alone.
			nbRecorder.Reset()
			_, err = controllerReconciler.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			Expect(nbRecorder.Count("GET /api/setup-keys/{id}")).To(Equal(1))
			Expect(nbRecorder.Count("PUT /api/setup-keys/{id}")).To(BeZero(), "unchanged setup key should not be updated")
			Expect(nbRecorder.Count("POST /api/setup-keys")).To(BeZero(), "unchanged setup key should not be recreated")
		})

		It("updates the setup key when the auto groups change", func() {
			groupA, groupB := createGroup("a"), createGroup("b")
			setupKey := createSetupKey(groupA)
			setupKeyID := setupKey.Status.SetupKeyID

			setupKey.Spec.AutoGroups = []nbv1alpha1.GroupReference{{ID: &groupB}}
			Expect(k8sClient.Update(ctx, setupKey)).To(Succeed())
			nbRecorder.Reset()
			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			Expect(nbRecorder.Count("PUT /api/setup-keys/{id}")).To(Equal(1))

			Expect(k8sClient.Get(ctx, nn, setupKey)).To(Succeed())
			Expect(setupKey.Status.SetupKeyID).To(Equal(setupKeyID), "setup key should be updated in place")
			resp, err := controllerReconciler.Netbird.SetupKeys.Get(ctx, setupKeyID)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.AutoGroups).To(Equal([]string{groupB}))
		})

		It("restores the auto groups when they drift", func() {
			groupA, groupB := createGroup("a"), createGroup("b")
			setupKey := createSetupKey(groupA)

			// Simulate an edit made in the dashboard.
			_, err := controllerReconciler.Netbird.SetupKeys.Update(ctx, setupKey.Status.SetupKeyID, api.SetupKeyRequest{
				AutoGroups: []string{groupA, groupB},
			})
			Expect(err).NotTo(HaveOccurred())

			_, err = controllerReconciler.Reconcile(ctx, reconcile.Request{NamespacedName: nn})
			Expect(err).NotTo(HaveOccurred())
			resp, err := controllerReconciler.Netbird.SetupKeys.Get(ctx, setupKey.Status.SetupKeyID)
			Expect(err).NotTo(HaveOccurred())
			Expect(resp.AutoGroups).To(Equal([]string{groupA}))
		})
	})
})
