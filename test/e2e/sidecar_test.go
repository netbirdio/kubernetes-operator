// SPDX-License-Identifier: BSD-3-Clause

//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/go-openapi/testify/v2/assert"
	"github.com/go-openapi/testify/v2/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/rand"
	"sigs.k8s.io/controller-runtime/pkg/client"

	nbv1alpha1 "github.com/netbirdio/kubernetes-operator/api/v1alpha1"
	"github.com/netbirdio/netbird/shared/management/http/api"
)

const (
	sidecarContainerName     = "netbird"
	sidecarProfileAnnotation = "netbird.io/sidecar-profile"
	// netbirdDNSDomain is the domain management gives peers when none is
	// configured, as in the harness deployment.
	netbirdDNSDomain = "netbird.selfhosted"
)

// TestSidecar injects the NetBird client into pods through SidecarProfiles, in
// both injection modes, and reaches an injected pod from the peer outside the
// cluster, by its NetBird IP and by the extra DNS label the profile gives it.
// The webhook runs with the chart's default failure policy, so a webhook that
// fails also fails the pod creation here.
func TestSidecar(t *testing.T) {
	t.Parallel()
	e := requireEnv(t)
	fx := e.requireNetworkFixtures(t)
	ns := e.createNamespace(t, "sidecar")

	// The pods join the group the outside peer may reach.
	setupKey := &nbv1alpha1.SetupKey{
		ObjectMeta: metav1.ObjectMeta{Name: "sidecar", Namespace: ns},
		Spec: nbv1alpha1.SetupKeySpec{
			Name:                "e2e-sidecar-" + rand.String(6),
			Ephemeral:           true,
			AllowExtraDnsLabels: true,
			AutoGroups:          []nbv1alpha1.GroupReference{{Name: new(resourcesGroup)}},
		},
	}
	require.NoError(t, e.k8s.Create(t.Context(), setupKey))
	e.waitReady(t, setupKey)

	// The memory limit is below the sidecar's default request, which only gives a
	// valid pod because the profile's resources replace the defaults.
	sidecarResources := corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("50m")},
		Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("96Mi")},
	}

	label := "sidecar-" + rand.String(6)
	containerLabel := "container-" + rand.String(6)
	for _, profile := range []*nbv1alpha1.SidecarProfile{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "sidecar", Namespace: ns},
			Spec: nbv1alpha1.SidecarProfileSpec{
				SetupKeyRef:    corev1.LocalObjectReference{Name: setupKey.Name},
				PodSelector:    &metav1.LabelSelector{MatchLabels: map[string]string{"app": "sidecar"}},
				ExtraDNSLabels: []string{label},
				// An env var the sidecar does not have by default: the merge puts it
				// first, and it must not take over fields of the var it displaces.
				ContainerOverride: &nbv1alpha1.ContainerOverride{
					Env: []corev1.EnvVar{{Name: "NB_LOG_LEVEL", Value: "debug"}},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "container", Namespace: ns},
			Spec: nbv1alpha1.SidecarProfileSpec{
				SetupKeyRef:    corev1.LocalObjectReference{Name: setupKey.Name},
				PodSelector:    &metav1.LabelSelector{MatchLabels: map[string]string{"app": "container"}},
				InjectionMode:  nbv1alpha1.InjectionModeContainer,
				ExtraDNSLabels: []string{containerLabel},
				ContainerOverride: &nbv1alpha1.ContainerOverride{
					Resources: &sidecarResources,
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "own-resolv-conf", Namespace: ns},
			Spec: nbv1alpha1.SidecarProfileSpec{
				SetupKeyRef: corev1.LocalObjectReference{Name: setupKey.Name},
				PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "own-resolv-conf"}},
			},
		},
	} {
		require.NoError(t, e.k8s.Create(t.Context(), profile))
	}

	t.Run("sidecar mode", func(t *testing.T) {
		// The init container reports through its termination message and always
		// exits 0, so a failed lookup fails the assertion below instead of leaving
		// the backend unready until it times out.
		_, err := e.newBackendWith(t.Context(), ns, "sidecar", corev1.ServiceTypeClusterIP, backendServicePort, corev1.Container{
			Name:  "dns-check",
			Image: e.clientImage,
			Command: []string{"sh", "-c", fmt.Sprintf(`for i in $(seq 40); do
  failed=""
  for name in %s.%s kubernetes.default.svc.cluster.local; do getent hosts "$name" || failed="$failed $name"; done
  [ -z "$failed" ] && { echo -n ok > /dev/termination-log; exit 0; }
  sleep 3
done
{ echo "did not resolve:$failed"; cat /etc/resolv.conf; } > /dev/termination-log`, label, netbirdDNSDomain)},
		})
		require.NoError(t, err)
		pod := e.onlyPod(t, ns, "sidecar")
		assert.EqualT(t, "sidecar", pod.Annotations[sidecarProfileAnnotation], "profile annotation")
		idx := slices.IndexFunc(pod.Spec.InitContainers, func(c corev1.Container) bool { return c.Name == sidecarContainerName })
		require.NotEqual(t, -1, idx, "no %s init container was injected", sidecarContainerName)
		require.NotNil(t, pod.Spec.InitContainers[idx].RestartPolicy, "the sidecar has no restart policy")
		assert.EqualT(t, corev1.ContainerRestartPolicyAlways, *pod.Spec.InitContainers[idx].RestartPolicy,
			"a native sidecar restarts always")
		assert.TrueT(t, slices.ContainsFunc(pod.Spec.InitContainers[idx].Env, func(e corev1.EnvVar) bool {
			return e.Name == "NB_LOG_LEVEL" && e.Value == "debug" && e.ValueFrom == nil
		}), "the env var of the profile's override: %v", pod.Spec.InitContainers[idx].Env)

		peer := e.waitPeerWithLabel(t, label)
		assert.TrueT(t, slices.Contains(groupIDs(peer.Groups), fx.resourcesGroupID), "the pod joined the setup key's auto-group")
		requireReachable(t, fx.laptop, fmt.Sprintf("http://%s:%d/hostname", peer.Ip, backendPort), pod.Name)
		requireReachable(t, fx.laptop, fmt.Sprintf("http://%s.%s:%d/hostname", label, netbirdDNSDomain, backendPort), pod.Name)

		idx = slices.IndexFunc(pod.Status.InitContainerStatuses, func(s corev1.ContainerStatus) bool { return s.Name == "dns-check" })
		require.NotEqual(t, -1, idx, "no status for the dns-check init container")
		terminated := pod.Status.InitContainerStatuses[idx].State.Terminated
		require.NotNil(t, terminated, "the dns-check init container has not finished")
		assert.EqualT(t, "ok", terminated.Message, "DNS in an init container")
		e.requirePodResolves(t, pod, label)
	})

	t.Run("container mode", func(t *testing.T) {
		e.createBackend(t, ns, "container")
		pod := e.onlyPod(t, ns, "container")
		assert.EqualT(t, "container", pod.Annotations[sidecarProfileAnnotation], "profile annotation")
		assert.TrueT(t, slices.ContainsFunc(pod.Spec.Containers, func(c corev1.Container) bool { return c.Name == sidecarContainerName }),
			"no %s container was injected", sidecarContainerName)
		for _, c := range pod.Spec.Containers {
			if c.Name != sidecarContainerName {
				continue
			}
			assert.TrueT(t, c.Resources.Requests.Cpu().Equal(resource.MustParse("50m")), "sidecar CPU request: %v", c.Resources)
			assert.TrueT(t, c.Resources.Limits.Memory().Equal(resource.MustParse("96Mi")), "sidecar memory limit: %v", c.Resources)
		}
		idx := slices.IndexFunc(pod.Spec.InitContainers, func(c corev1.Container) bool { return c.Name == "resolv-conf" })
		require.NotEqual(t, -1, idx, "no resolv-conf init container was injected")
		resolvConf := pod.Spec.InitContainers[idx].Resources
		assert.FalseT(t, resolvConf.Requests.Cpu().IsZero(), "resolv-conf CPU request: %v", resolvConf)
		assert.FalseT(t, resolvConf.Requests.Memory().IsZero(), "resolv-conf memory request: %v", resolvConf)
		assert.FalseT(t, resolvConf.Limits.Memory().IsZero(), "resolv-conf memory limit: %v", resolvConf)
		e.requirePodResolves(t, pod, containerLabel)
	})

	t.Run("no matching profile", func(t *testing.T) {
		e.createBackend(t, ns, "plain")
		pod := e.onlyPod(t, ns, "plain")
		assert.Empty(t, pod.Annotations[sidecarProfileAnnotation], "profile annotation on a pod no profile selects")
		containers := slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers)
		assert.FalseT(t, slices.ContainsFunc(containers, func(c corev1.Container) bool { return c.Name == sidecarContainerName }),
			"a pod no profile selects was injected")
	})

	// A container may mount its own /etc/resolv.conf. Injection must leave that
	// mount alone: a second one at the same path makes the pod invalid.
	for _, tc := range []struct {
		name string
		init bool
	}{
		{name: "container with its own resolv.conf mount"},
		{name: "init container with its own resolv.conf mount", init: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			own := corev1.VolumeMount{Name: "own-dns", MountPath: "/etc/resolv.conf", SubPath: "resolv.conf"}
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      sanitizeName(tc.name),
					Namespace: ns,
					Labels:    map[string]string{"app": "own-resolv-conf"},
				},
				Spec: corev1.PodSpec{
					Volumes:    []corev1.Volume{{Name: own.Name, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}},
					Containers: []corev1.Container{{Name: "app", Image: agnhostImage}},
				},
			}
			if tc.init {
				pod.Spec.InitContainers = []corev1.Container{{Name: "own", Image: agnhostImage, VolumeMounts: []corev1.VolumeMount{own}}}
			} else {
				pod.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{own}
			}

			require.NoError(t, e.k8s.Create(t.Context(), pod, client.DryRunAll))
			require.EqualT(t, "own-resolv-conf", pod.Annotations[sidecarProfileAnnotation], "profile annotation")

			containers := pod.Spec.Containers
			name := "app"
			if tc.init {
				containers, name = pod.Spec.InitContainers, "own"
			}
			idx := slices.IndexFunc(containers, func(c corev1.Container) bool { return c.Name == name })
			require.NotEqual(t, -1, idx, "container %s is missing", name)
			assert.Equal(t, []corev1.VolumeMount{own}, slices.DeleteFunc(containers[idx].VolumeMounts, func(m corev1.VolumeMount) bool {
				return m.MountPath != own.MountPath
			}), "mounts at %s", own.MountPath)
		})
	}
}

// onlyPod returns the single pod of a backend created by createBackend.
func (e *environment) onlyPod(t *testing.T, namespace, app string) corev1.Pod {
	t.Helper()
	pods := &corev1.PodList{}
	require.NoError(t, e.k8s.List(t.Context(), pods, client.InNamespace(namespace), client.MatchingLabels{"app": app}))
	require.Len(t, pods.Items, 1, "pods of %s", app)
	return pods.Items[0]
}

// requirePodResolves waits until the backend in the pod resolves both its own
// NetBird name and its Service's cluster name. NetBird configures DNS from its
// own container, so a lookup from another peer says nothing about this one.
// agnhost's /dial makes the request from inside the backend's container.
func (e *environment) requirePodResolves(t *testing.T, pod corev1.Pod, label string) {
	t.Helper()
	app := pod.Labels["app"]
	for _, target := range []struct {
		host string
		port int
	}{
		{host: label + "." + netbirdDNSDomain, port: backendPort},
		{host: fmt.Sprintf("%s.%s.svc.cluster.local", app, pod.Namespace), port: backendServicePort},
	} {
		err := eventually(t.Context(), reachTimeout, func(ctx context.Context) error {
			body, err := e.clientset.CoreV1().Pods(pod.Namespace).ProxyGet("http", pod.Name, strconv.Itoa(backendPort), "/dial", map[string]string{
				"host":     target.host,
				"port":     strconv.Itoa(target.port),
				"protocol": "http",
				"request":  "hostname",
			}).DoRaw(ctx)
			if err != nil {
				return err
			}
			var res struct {
				Responses []string `json:"responses"`
			}
			if err := json.Unmarshal(body, &res); err != nil {
				return fmt.Errorf("decode %q: %w", body, err)
			}
			if !slices.Contains(res.Responses, pod.Name) {
				return fmt.Errorf("dialing %s from pod %s answered %s", target.host, pod.Name, body)
			}
			return nil
		})
		require.NoError(t, err, "DNS for %s in pod %s", target.host, pod.Name)
	}
}

// waitPeerWithLabel waits for a connected peer carrying the extra DNS label. The
// API lists extra labels as names in the account's DNS domain.
func (e *environment) waitPeerWithLabel(t *testing.T, label string) api.Peer {
	t.Helper()
	name := label + "." + netbirdDNSDomain
	var peer api.Peer
	require.Eventually(t, func(ctx context.Context) error {
		peers, err := e.nb.Peers.List(ctx)
		if err != nil {
			return err
		}
		idx := slices.IndexFunc(peers, func(p api.Peer) bool { return slices.Contains(p.ExtraDnsLabels, name) })
		if idx == -1 {
			return fmt.Errorf("no peer carries the label %s", label)
		}
		if !peers[idx].Connected {
			return fmt.Errorf("peer %s with the label %s is not connected", peers[idx].Name, label)
		}
		peer = peers[idx]
		return nil
	}, readyTimeout, 2*time.Second)
	return peer
}
