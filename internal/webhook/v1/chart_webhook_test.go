// SPDX-License-Identifier: BSD-3-Clause

package v1

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	podWebhookName         = "mpod-v1.netbird.io"
	criticalPodWebhookName = "mpod-critical-v1.netbird.io"
)

// renderPodWebhook renders the chart's MutatingWebhookConfiguration.
func renderPodWebhook(kubeVersion string) *admissionregistrationv1.MutatingWebhookConfiguration {
	GinkgoHelper()

	helm, err := exec.LookPath("helm")
	if err != nil && os.Getenv("CI") == "" {
		Skip("helm is not installed")
	}
	Expect(err).NotTo(HaveOccurred())

	chart := filepath.Join("..", "..", "..", "charts", "netbird-operator")
	cmd := exec.Command(helm, "template", "test", chart, "--kube-version", kubeVersion, "--show-only", "templates/webhook.yaml")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	Expect(err).NotTo(HaveOccurred(), stderr.String())

	for doc := range strings.SplitSeq(string(out), "\n---\n") {
		webhookCfg := &admissionregistrationv1.MutatingWebhookConfiguration{}
		Expect(yaml.Unmarshal([]byte(doc), webhookCfg)).To(Succeed())
		if webhookCfg.Kind == "MutatingWebhookConfiguration" {
			return webhookCfg
		}
	}
	Fail("the chart rendered no MutatingWebhookConfiguration")
	return nil
}

var _ = Describe("Chart pod webhook", Ordered, func() {
	type testPod struct {
		name        string
		annotations map[string]string
		spec        corev1.PodSpec
		webhook     string
	}
	pods := []testPod{
		{name: "ordinary", webhook: podWebhookName},
		{name: "host-network", spec: corev1.PodSpec{HostNetwork: true}, webhook: criticalPodWebhookName},
		{name: "node-critical", spec: corev1.PodSpec{PriorityClassName: "system-node-critical"}, webhook: criticalPodWebhookName},
		{name: "cluster-critical", spec: corev1.PodSpec{PriorityClassName: "system-cluster-critical"}, webhook: criticalPodWebhookName},
		{
			name:        "critical-other-annotation",
			annotations: map[string]string{"foo": "bar"},
			spec:        corev1.PodSpec{HostNetwork: true},
			webhook:     criticalPodWebhookName,
		},
		{
			// The injector treats an empty annotation as not set.
			name:        "critical-empty-setup-key",
			annotations: map[string]string{setupKeyAnnotation: ""},
			spec:        corev1.PodSpec{HostNetwork: true},
			webhook:     criticalPodWebhookName,
		},
		{
			name:        "critical-setup-key",
			annotations: map[string]string{setupKeyAnnotation: "key"},
			spec:        corev1.PodSpec{HostNetwork: true, PriorityClassName: "system-node-critical"},
			webhook:     podWebhookName,
		},
	}
	createPod := func(p testPod) error {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: p.name, Namespace: "default", Annotations: p.annotations},
			Spec:       *p.spec.DeepCopy(),
		}
		pod.Spec.Containers = []corev1.Container{{Name: "main", Image: "test"}}
		// Dry run requests go through admission without leaving pods behind.
		return k8sClient.Create(ctx, pod, client.DryRunAll)
	}
	install := func(webhookCfg *admissionregistrationv1.MutatingWebhookConfiguration) {
		GinkgoHelper()
		Expect(k8sClient.Create(ctx, webhookCfg)).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Delete(ctx, webhookCfg)).To(Succeed())
			// The API server applies the removal with a delay.
			Eventually(func() error { return createPod(pods[0]) }, "30s").Should(Succeed())
		})
	}

	BeforeAll(func() {
		Expect(admissionregistrationv1.AddToScheme(k8sClient.Scheme())).To(Succeed())
	})

	It("only blocks non-critical pods while the operator is down", func() {
		// The service of the rendered webhook does not exist, so every call fails.
		install(renderPodWebhook("1.28.0"))
		Eventually(func() error { return createPod(pods[0]) }, "30s").Should(MatchError(ContainSubstring("failed calling webhook")))

		for _, p := range pods {
			err := createPod(p)
			if p.webhook == criticalPodWebhookName {
				Expect(err).NotTo(HaveOccurred(), p.name)
			} else {
				Expect(err).To(MatchError(ContainSubstring("failed calling webhook")), p.name)
			}
		}
	})

	It("sends each pod to exactly one webhook while the operator is up", func() {
		var mu sync.Mutex
		calls := map[string][]string{}
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			review := &admissionv1.AdmissionReview{}
			if err := json.NewDecoder(r.Body).Decode(review); err != nil || review.Request == nil {
				http.Error(w, "invalid admission review", http.StatusBadRequest)
				return
			}
			mu.Lock()
			calls[review.Request.Name] = append(calls[review.Request.Name], strings.TrimPrefix(r.URL.Path, "/"))
			mu.Unlock()
			review.Response = &admissionv1.AdmissionResponse{UID: review.Request.UID, Allowed: true}
			review.Request = nil
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(review)
		}))
		DeferCleanup(server.Close)

		webhookCfg := renderPodWebhook("1.28.0")
		for i := range webhookCfg.Webhooks {
			url := server.URL + "/" + webhookCfg.Webhooks[i].Name
			webhookCfg.Webhooks[i].ClientConfig = admissionregistrationv1.WebhookClientConfig{
				URL:      &url,
				CABundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
			}
		}
		install(webhookCfg)
		probe := testPod{name: "probe"}
		Eventually(func(g Gomega) {
			g.Expect(createPod(probe)).To(Succeed())
			mu.Lock()
			defer mu.Unlock()
			g.Expect(calls[probe.name]).NotTo(BeEmpty())
		}, "30s").Should(Succeed())

		for _, p := range pods {
			Expect(createPod(p)).To(Succeed(), p.name)
			mu.Lock()
			got := calls[p.name]
			mu.Unlock()
			Expect(got).To(Equal([]string{p.webhook}), p.name)
		}
	})

	It("keeps a single webhook on Kubernetes without match conditions", func() {
		webhookCfg := renderPodWebhook("1.27.0")
		Expect(webhookCfg.Webhooks).To(HaveLen(1))
		Expect(webhookCfg.Webhooks[0].Name).To(Equal(podWebhookName))
		Expect(webhookCfg.Webhooks[0].MatchConditions).To(BeEmpty())
	})
})
