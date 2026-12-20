// SPDX-License-Identifier: BSD-3-Clause

package v1

import (
	"context"
	"testing"

	"github.com/go-openapi/testify/v2/require"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kruntime "k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	nbv1 "github.com/netbirdio/kubernetes-operator/api/v1"
	nbv1alpha1 "github.com/netbirdio/kubernetes-operator/api/v1alpha1"
)

func TestPodInjectorSidecarProfile(t *testing.T) {
	t.Parallel()

	for _, mode := range []nbv1alpha1.InjectionMode{nbv1alpha1.InjectionModeContainer, nbv1alpha1.InjectionModeSidecar} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()

			setupKey := &nbv1alpha1.SetupKey{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test",
					Namespace: "test",
				},
				Spec: nbv1alpha1.SetupKeySpec{
					Name:      "test",
					Ephemeral: true,
				},
			}
			sidecarProfile := &nbv1alpha1.SidecarProfile{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test",
					Namespace: "test",
				},
				Spec: nbv1alpha1.SidecarProfileSpec{
					SetupKeyRef: corev1.LocalObjectReference{
						Name: "test",
					},
					InjectionMode: mode,
				},
			}

			scheme := kruntime.NewScheme()
			err := corev1.AddToScheme(scheme)
			require.NoError(t, err)
			err = nbv1alpha1.AddToScheme(scheme)
			require.NoError(t, err)
			k8sClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sidecarProfile, setupKey).Build()
			injector := PodNetbirdInjector{
				client:        k8sClient,
				managementURL: "https://api.netbird.io",
				clientImage:   "netbirdio/netbird:latest",
			}

			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test",
					Namespace: "test",
				},
				Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{
						{
							Name: "app-init",
						},
					},
					Containers: []corev1.Container{
						{
							Name: "app",
						},
					},
				},
			}
			err = injector.Default(t.Context(), pod)
			require.NoError(t, err)

			require.EqualT(t, "test", pod.Annotations[SidecarProfileAnnotation])
			switch mode {
			case nbv1alpha1.InjectionModeContainer:
				require.Len(t, pod.Spec.InitContainers, 2)
				require.EqualT(t, "resolv-conf", pod.Spec.InitContainers[0].Name)
				require.EqualT(t, "app-init", pod.Spec.InitContainers[1].Name)
				require.Len(t, pod.Spec.Containers, 2)
				require.EqualT(t, "netbird", pod.Spec.Containers[0].Name)
				require.EqualT(t, "app", pod.Spec.Containers[1].Name)
			case nbv1alpha1.InjectionModeSidecar:
				require.Len(t, pod.Spec.InitContainers, 3)
				require.EqualT(t, "resolv-conf", pod.Spec.InitContainers[0].Name)
				require.Nil(t, pod.Spec.InitContainers[0].RestartPolicy)
				require.EqualT(t, "netbird", pod.Spec.InitContainers[1].Name)
				require.EqualT(t, corev1.ContainerRestartPolicyAlways, *pod.Spec.InitContainers[1].RestartPolicy)
				require.EqualT(t, "app-init", pod.Spec.InitContainers[2].Name)
				require.Len(t, pod.Spec.Containers, 1)
				require.EqualT(t, "app", pod.Spec.Containers[0].Name)
			}

			require.EqualT(t, "resolv-conf", pod.Spec.InitContainers[len(pod.Spec.InitContainers)-1].VolumeMounts[0].Name)
			require.EqualT(t, "resolv-conf", pod.Spec.Containers[len(pod.Spec.Containers)-1].VolumeMounts[0].Name)
		})
	}
}

var _ = Describe("Pod Webhook", func() {
	var (
		obj       *corev1.Pod
		defaulter PodNetbirdInjector
	)

	BeforeEach(func() {
		obj = &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "test",
				Namespace:   "test",
				Annotations: make(map[string]string),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{
						Name: "test",
					},
				},
			},
		}
		defaulter = PodNetbirdInjector{
			client:        k8sClient,
			managementURL: "https://api.netbird.io",
			clientImage:   "netbirdio/netbird:latest",
		}
		Expect(defaulter).NotTo(BeNil(), "Expected defaulter to be initialized")
		Expect(obj).NotTo(BeNil(), "Expected obj to be initialized")
	})

	AfterEach(func() {
	})

	Context("When creating Pod without annotation", func() {
		It("Should not modify anything", func() {
			err := defaulter.Default(context.Background(), obj)
			Expect(err).NotTo(HaveOccurred())
			Expect(obj.Spec.Containers).To(HaveLen(1))
		})
	})

	Context("When creating Pod with annotation", func() {
		BeforeEach(func() {
			obj.Annotations[setupKeyAnnotation] = "test"
		})

		When("NBSetupKey doesn't exist", func() {
			It("Should fail", func() {
				Expect(defaulter.Default(context.Background(), obj)).To(HaveOccurred())
				Expect(obj.Spec.Containers).To(HaveLen(1))
			})
		})

		When("NBSetupKey exists", Ordered, func() {
			BeforeAll(func() {
				sk := nbv1.NBSetupKey{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "test",
						Namespace: "test",
					},
					Spec: nbv1.NBSetupKeySpec{
						SecretKeyRef: corev1.SecretKeySelector{
							LocalObjectReference: corev1.LocalObjectReference{
								Name: "test",
							},
							Key: "test",
						},
					},
				}

				err := k8sClient.Create(context.Background(), &corev1.Namespace{
					ObjectMeta: metav1.ObjectMeta{
						Name: "test",
					},
				})
				Expect(err).NotTo(HaveOccurred())

				err = k8sClient.Create(context.Background(), &sk)
				Expect(err).NotTo(HaveOccurred())

				sk.Status = nbv1.NBSetupKeyStatus{
					Conditions: []nbv1.NBCondition{
						{
							Type:   nbv1.NBSetupKeyReady,
							Status: corev1.ConditionTrue,
						},
					},
				}

				err = k8sClient.Status().Update(context.Background(), &sk)
				Expect(err).NotTo(HaveOccurred())
			})

			It("Should inject NB container", func() {
				Expect(defaulter.Default(context.Background(), obj)).NotTo(HaveOccurred())
				Expect(obj.Spec.Containers).To(HaveLen(2))
				Expect(obj.Spec.Containers[1].Name).To(Equal("netbird"))
			})

			It("Should inject NB container as native sidecar when init-sidecar annotation is true", func() {
				obj.Annotations[sidecarAnnotation] = "true"
				Expect(defaulter.Default(context.Background(), obj)).NotTo(HaveOccurred())
				Expect(obj.Spec.Containers).To(HaveLen(1), "original containers should be unchanged")
				Expect(obj.Spec.InitContainers).To(HaveLen(1))
				Expect(obj.Spec.InitContainers[0].Name).To(Equal("netbird"))
				Expect(obj.Spec.InitContainers[0].RestartPolicy).NotTo(BeNil())
				Expect(*obj.Spec.InitContainers[0].RestartPolicy).To(Equal(corev1.ContainerRestartPolicyAlways))
			})

			It("Should inject NB as regular container when init-sidecar annotation is false", func() {
				obj.Annotations[sidecarAnnotation] = "false"
				Expect(defaulter.Default(context.Background(), obj)).NotTo(HaveOccurred())
				Expect(obj.Spec.Containers).To(HaveLen(2))
				Expect(obj.Spec.Containers[1].Name).To(Equal("netbird"))
				Expect(obj.Spec.InitContainers).To(BeEmpty())
			})

			It("Should inject NB as regular container when init-sidecar annotation is absent", func() {
				delete(obj.Annotations, sidecarAnnotation)
				Expect(defaulter.Default(context.Background(), obj)).NotTo(HaveOccurred())
				Expect(obj.Spec.Containers).To(HaveLen(2))
				Expect(obj.Spec.Containers[1].Name).To(Equal("netbird"))
				Expect(obj.Spec.InitContainers).To(BeEmpty())
			})

		})
	})
})

// A strategic merge puts the entries only the override has before those of the
// base, so the merged lists are not in the order of the base container. Each
// entry must still come out with its own fields and nothing from the entry that
// was at its position before.
func TestPodInjectorContainerOverrideEnv(t *testing.T) {
	t.Parallel()

	setupKey := &nbv1alpha1.SetupKey{
		ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "test"},
	}
	sidecarProfile := &nbv1alpha1.SidecarProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "test"},
		Spec: nbv1alpha1.SidecarProfileSpec{
			SetupKeyRef:   corev1.LocalObjectReference{Name: "test"},
			InjectionMode: nbv1alpha1.InjectionModeSidecar,
			ContainerOverride: &nbv1alpha1.ContainerOverride{
				Env: []corev1.EnvVar{
					{Name: "NB_LOG_LEVEL", Value: "debug"},
					{Name: "NB_LOG_FILE", Value: "/dev/stderr"},
				},
			},
		},
	}
	scheme := kruntime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, nbv1alpha1.AddToScheme(scheme))
	injector := PodNetbirdInjector{
		client:        fake.NewClientBuilder().WithScheme(scheme).WithObjects(sidecarProfile, setupKey).Build(),
		managementURL: "https://api.netbird.io",
		clientImage:   "netbirdio/netbird:latest",
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "test"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app"}},
		},
	}
	require.NoError(t, injector.Default(t.Context(), pod))

	container := pod.Spec.InitContainers[1]
	require.EqualT(t, "netbird", container.Name)
	env := map[string]corev1.EnvVar{}
	for _, e := range container.Env {
		// The API server refuses an env var with both.
		require.False(t, e.Value != "" && e.ValueFrom != nil, "env var %s has a value and a valueFrom", e.Name)
		env[e.Name] = e
	}
	require.Len(t, env, len(container.Env), "an env var is listed twice")
	require.EqualT(t, "debug", env["NB_LOG_LEVEL"].Value, "added by the override")
	require.EqualT(t, "/dev/stderr", env["NB_LOG_FILE"].Value, "changed by the override")
	require.EqualT(t, "https://api.netbird.io", env["NB_MANAGEMENT_URL"].Value, "left as it was")
	require.NotNil(t, env["NB_SETUP_KEY"].ValueFrom)
	require.Empty(t, env["NB_SETUP_KEY"].Value)
	require.Len(t, container.VolumeMounts, 5)
}

// A namespace with a ResourceQuota refuses pods with a container that lacks the
// resources the quota counts, so both injected containers need them, and the
// profile must be able to change those of the sidecar.
func TestPodInjectorResources(t *testing.T) {
	t.Parallel()

	resolvConf := corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("10m"),
			corev1.ResourceMemory: resource.MustParse("16Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceMemory: resource.MustParse("32Mi"),
		},
	}
	for _, tc := range []struct {
		name     string
		override *nbv1alpha1.ContainerOverride
		want     corev1.ResourceRequirements
	}{
		{
			name: "default",
			want: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("128Mi"),
				},
			},
		},
		{
			name:     "override without resources",
			override: &nbv1alpha1.ContainerOverride{Image: "netbirdio/netbird:other"},
			want: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("100m"),
					corev1.ResourceMemory: resource.MustParse("128Mi"),
				},
			},
		},
		{
			// Merged with the defaults, this limit would sit below the 128Mi request
			// and the pod would be invalid.
			name: "replaced as a whole",
			override: &nbv1alpha1.ContainerOverride{
				Resources: &corev1.ResourceRequirements{
					Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")},
				},
			},
			want: corev1.ResourceRequirements{
				Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")},
			},
		},
		{
			name: "requests and limits",
			override: &nbv1alpha1.ContainerOverride{
				Resources: &corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("10m"),
						corev1.ResourceMemory: resource.MustParse("64Mi"),
					},
					Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")},
				},
			},
			want: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("10m"),
					corev1.ResourceMemory: resource.MustParse("64Mi"),
				},
				Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")},
			},
		},
		{
			name:     "emptied",
			override: &nbv1alpha1.ContainerOverride{Resources: &corev1.ResourceRequirements{}},
			want:     corev1.ResourceRequirements{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			setupKey := &nbv1alpha1.SetupKey{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "test"},
			}
			sidecarProfile := &nbv1alpha1.SidecarProfile{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "test"},
				Spec: nbv1alpha1.SidecarProfileSpec{
					SetupKeyRef:       corev1.LocalObjectReference{Name: "test"},
					InjectionMode:     nbv1alpha1.InjectionModeSidecar,
					ContainerOverride: tc.override,
				},
			}
			scheme := kruntime.NewScheme()
			require.NoError(t, corev1.AddToScheme(scheme))
			require.NoError(t, nbv1alpha1.AddToScheme(scheme))
			injector := PodNetbirdInjector{
				client:      fake.NewClientBuilder().WithScheme(scheme).WithObjects(sidecarProfile, setupKey).Build(),
				clientImage: "netbirdio/netbird:latest",
			}

			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "test"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app"}},
				},
			}
			require.NoError(t, injector.Default(t.Context(), pod))

			require.Len(t, pod.Spec.InitContainers, 2)
			require.EqualT(t, "resolv-conf", pod.Spec.InitContainers[0].Name)
			require.True(t, equality.Semantic.DeepEqual(resolvConf, pod.Spec.InitContainers[0].Resources), "resolv-conf: %v", pod.Spec.InitContainers[0].Resources)
			require.EqualT(t, "netbird", pod.Spec.InitContainers[1].Name)
			require.True(t, equality.Semantic.DeepEqual(tc.want, pod.Spec.InitContainers[1].Resources), "netbird: %v", pod.Spec.InitContainers[1].Resources)
			require.Empty(t, pod.Spec.Containers[0].Resources, "the pod's own containers are left alone")
		})
	}
}

// NetBird configures DNS by rewriting /etc/resolv.conf from inside its own
// container. The other containers only resolve NetBird names if they mount that
// same file instead of the one kubelet would give them.
func TestPodInjectorSharesResolvConf(t *testing.T) {
	t.Parallel()

	for _, mode := range []nbv1alpha1.InjectionMode{nbv1alpha1.InjectionModeContainer, nbv1alpha1.InjectionModeSidecar} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()

			setupKey := &nbv1alpha1.SetupKey{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "test"},
			}
			sidecarProfile := &nbv1alpha1.SidecarProfile{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "test"},
				Spec: nbv1alpha1.SidecarProfileSpec{
					SetupKeyRef:   corev1.LocalObjectReference{Name: "test"},
					InjectionMode: mode,
				},
			}
			scheme := kruntime.NewScheme()
			require.NoError(t, corev1.AddToScheme(scheme))
			require.NoError(t, nbv1alpha1.AddToScheme(scheme))
			injector := PodNetbirdInjector{
				client:      fake.NewClientBuilder().WithScheme(scheme).WithObjects(sidecarProfile, setupKey).Build(),
				clientImage: "netbirdio/netbird:latest",
			}

			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: "test"},
				Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{{Name: "init-one"}, {Name: "init-two"}},
					Containers:     []corev1.Container{{Name: "app-one"}, {Name: "app-two"}},
				},
			}
			require.NoError(t, injector.Default(t.Context(), pod))

			resolvConf := corev1.VolumeMount{Name: "resolv-conf", MountPath: "/etc/resolv.conf", SubPath: "resolv.conf"}
			checked := 0
			for _, container := range append(pod.Spec.InitContainers, pod.Spec.Containers...) {
				// This one seeds the shared file from kubelet's resolv.conf.
				if container.Name == "resolv-conf" {
					continue
				}
				var mounts []corev1.VolumeMount
				for _, mount := range container.VolumeMounts {
					if mount.MountPath == resolvConf.MountPath {
						mounts = append(mounts, mount)
					}
				}
				require.Equal(t, []corev1.VolumeMount{resolvConf}, mounts, "container %s", container.Name)
				checked++
			}
			require.EqualT(t, 5, checked, "netbird, two init and two app containers")
		})
	}
}

// A pod is invalid if a container has two mounts at the same path, so a
// container that already mounts something at /etc/resolv.conf must keep its own
// mount and not get the shared one. The check is per container: the others in
// the pod still get the shared mount.
func TestMountResolvConf(t *testing.T) {
	t.Parallel()

	shared := corev1.VolumeMount{Name: "resolv-conf", MountPath: "/etc/resolv.conf", SubPath: "resolv.conf"}
	own := corev1.VolumeMount{Name: "own-dns", MountPath: "/etc/resolv.conf", SubPath: "resolv.conf"}
	trailingSlash := corev1.VolumeMount{Name: "own-dns", MountPath: "/etc/resolv.conf/"}
	other := corev1.VolumeMount{Name: "data", MountPath: "/data"}

	for _, tc := range []struct {
		name   string
		mounts [][]corev1.VolumeMount
		want   [][]corev1.VolumeMount
	}{
		{
			name:   "no mounts",
			mounts: [][]corev1.VolumeMount{nil},
			want:   [][]corev1.VolumeMount{{shared}},
		},
		{
			name:   "unrelated mount",
			mounts: [][]corev1.VolumeMount{{other}},
			want:   [][]corev1.VolumeMount{{other, shared}},
		},
		{
			name:   "existing mount",
			mounts: [][]corev1.VolumeMount{{own}},
			want:   [][]corev1.VolumeMount{{own}},
		},
		{
			name:   "existing mount with a trailing slash",
			mounts: [][]corev1.VolumeMount{{trailingSlash}},
			want:   [][]corev1.VolumeMount{{trailingSlash}},
		},
		{
			name:   "only one of two containers has its own mount",
			mounts: [][]corev1.VolumeMount{{own}, {other}},
			want:   [][]corev1.VolumeMount{{own}, {other, shared}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			containers := make([]corev1.Container, len(tc.mounts))
			for i, mounts := range tc.mounts {
				containers[i].VolumeMounts = mounts
			}
			mountResolvConf(&corev1.Pod{}, containers)
			for i, want := range tc.want {
				require.Equal(t, want, containers[i].VolumeMounts)
			}
		})
	}
}
