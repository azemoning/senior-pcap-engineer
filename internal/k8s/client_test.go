package k8s

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestNewClient_WithEmptyKubeconfig_FindsDefault(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping k8s integration test")
	}

	client, err := NewClient("", "")
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if client == nil {
		t.Fatal("expected non-nil client")
	}
	if client.Clientset() == nil {
		t.Fatal("expected non-nil clientset")
	}
}

func newFakeClient() *Client {
	return &Client{
		clientset: fake.NewSimpleClientset(),
		config:    nil,
	}
}

func TestClientset_ReturnsInterface(t *testing.T) {
	c := newFakeClient()
	if c.Clientset() == nil {
		t.Fatal("expected non-nil clientset")
	}
}

func TestPods_ReturnsPodInterface(t *testing.T) {
	c := newFakeClient()
	pods := c.Pods("default")
	if pods == nil {
		t.Fatal("expected non-nil pods interface")
	}
}

func TestServices_ReturnsServiceInterface(t *testing.T) {
	c := newFakeClient()
	svcs := c.Services("default")
	if svcs == nil {
		t.Fatal("expected non-nil services interface")
	}
}

func TestEndpoints_ReturnsEndpointsInterface(t *testing.T) {
	c := newFakeClient()
	eps := c.Endpoints("default")
	if eps == nil {
		t.Fatal("expected non-nil endpoints interface")
	}
}

func TestServerVersion_ReturnsVersion(t *testing.T) {
	c := newFakeClient()
	version, err := c.ServerVersion()
	if err != nil {
		t.Fatalf("ServerVersion failed: %v", err)
	}
	if version == "" {
		t.Fatal("expected non-empty version")
	}
}

func TestAddEphemeralContainer_CallsAPI(t *testing.T) {
	c := newFakeClient()
	ctx := context.Background()

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pod",
			Namespace: "default",
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "main", Image: "busybox"},
			},
		},
	}

	_, err := c.Pods("default").Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("creating pod: %v", err)
	}

	ec := &corev1.EphemeralContainer{
		EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Name:  "debug",
			Image: "busybox",
		},
	}

	err = c.AddEphemeralContainer(ctx, "default", "test-pod", ec)
	if err != nil {
		t.Fatalf("AddEphemeralContainer failed: %v", err)
	}
}
