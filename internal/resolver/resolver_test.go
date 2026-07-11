package resolver

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
)

type fakeClient struct {
	clientset *fake.Clientset
}

func (f *fakeClient) Pods(ns string) corev1client.PodInterface {
	return f.clientset.CoreV1().Pods(ns)
}

func (f *fakeClient) Services(ns string) corev1client.ServiceInterface {
	return f.clientset.CoreV1().Services(ns)
}

func (f *fakeClient) Endpoints(ns string) corev1client.EndpointsInterface {
	return f.clientset.CoreV1().Endpoints(ns)
}

func TestResolve_ByLabel(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "api-1",
				Namespace: "prod",
				Labels:    map[string]string{"app": "api", "env": "prod"},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "api-2",
				Namespace: "prod",
				Labels:    map[string]string{"app": "api", "env": "staging"},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
	)

	r := &Resolver{client: &fakeClient{clientset: cs}}
	targets, err := r.Resolve(context.Background(), Opts{
		Namespace:     "prod",
		LabelSelector: "app=api,env=prod",
	})
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(targets))
	}
	if targets[0].Name != "api-1" {
		t.Errorf("expected api-1, got %s", targets[0].Name)
	}
}

func TestResolve_ByPodGlob(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "web-abc", Namespace: "prod"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "web-def", Namespace: "prod"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "api-xyz", Namespace: "prod"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
	)

	r := &Resolver{client: &fakeClient{clientset: cs}}
	targets, err := r.Resolve(context.Background(), Opts{
		Namespace: "prod",
		PodGlob:   "web-*",
	})
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(targets))
	}
}

func TestResolve_ByService(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&corev1.Endpoints{
			ObjectMeta: metav1.ObjectMeta{Name: "api-svc", Namespace: "prod"},
			Subsets: []corev1.EndpointSubset{{
				Addresses: []corev1.EndpointAddress{{
					IP:        "10.0.0.1",
					TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: "api-1", Namespace: "prod"},
				}},
			}},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: "prod"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
	)

	r := &Resolver{client: &fakeClient{clientset: cs}}
	targets, err := r.Resolve(context.Background(), Opts{
		Namespace:   "prod",
		ServiceName: "api-svc",
	})
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(targets))
	}
	if targets[0].Name != "api-1" {
		t.Errorf("expected api-1, got %s", targets[0].Name)
	}
}

func TestResolve_NonRunningPodsFiltered(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "pending-pod", Namespace: "prod"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodPending},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "running-pod", Namespace: "prod"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
	)

	r := &Resolver{client: &fakeClient{clientset: cs}}
	targets, err := r.Resolve(context.Background(), Opts{Namespace: "prod"})
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(targets))
	}
	if targets[0].Name != "running-pod" {
		t.Errorf("expected running-pod, got %s", targets[0].Name)
	}
}

func TestResolve_EmptyResult(t *testing.T) {
	cs := fake.NewSimpleClientset()
	r := &Resolver{client: &fakeClient{clientset: cs}}
	targets, err := r.Resolve(context.Background(), Opts{Namespace: "empty"})
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if len(targets) != 0 {
		t.Fatalf("expected 0 targets, got %d", len(targets))
	}
}
