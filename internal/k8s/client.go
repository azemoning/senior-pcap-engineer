package k8s

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"
)

type Client struct {
	clientset kubernetes.Interface
	config    *rest.Config
}

func NewClient(kubeconfigPath, namespaceOverride string) (*Client, error) {
	config, err := buildConfig(kubeconfigPath)
	if err != nil {
		return nil, fmt.Errorf("building k8s config: %w", err)
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("creating clientset: %w", err)
	}

	return &Client{
		clientset: clientset,
		config:    config,
	}, nil
}

func buildConfig(kubeconfigPath string) (*rest.Config, error) {
	if kubeconfigPath == "" {
		if home, _ := os.UserHomeDir(); home != "" {
			kubeconfigPath = filepath.Join(home, ".kube", "config")
		}
	}

	config, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		config, err = rest.InClusterConfig()
		if err != nil {
			return nil, fmt.Errorf("no kubeconfig found: %w", err)
		}
	}

	return config, nil
}

func (c *Client) Clientset() kubernetes.Interface {
	return c.clientset
}

func (c *Client) Config() *rest.Config {
	return c.config
}

func (c *Client) Pods(namespace string) corev1client.PodInterface {
	return c.clientset.CoreV1().Pods(namespace)
}

func (c *Client) Services(namespace string) corev1client.ServiceInterface {
	return c.clientset.CoreV1().Services(namespace)
}

func (c *Client) Endpoints(namespace string) corev1client.EndpointsInterface {
	return c.clientset.CoreV1().Endpoints(namespace)
}

func (c *Client) ServerVersion() (string, error) {
	version, err := c.clientset.Discovery().ServerVersion()
	if err != nil {
		return "", err
	}
	return version.GitVersion, nil
}

func (c *Client) Exec(ctx context.Context, namespace, pod, container string, command []string) (remotecommand.Executor, error) {
	req := c.clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Namespace(namespace).
		Name(pod).
		SubResource("exec").
		Param("container", container)

	for _, cmd := range command {
		req.Param("command", cmd)
	}

	req.Param("stdout", "true")
	req.Param("stderr", "true")
	req.Param("stdin", "true")

	executor, err := remotecommand.NewSPDYExecutor(c.config, "POST", req.URL())
	if err != nil {
		return nil, fmt.Errorf("creating executor: %w", err)
	}

	return executor, nil
}

func (c *Client) Attach(ctx context.Context, namespace, pod, container string) (remotecommand.Executor, error) {
	req := c.clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Namespace(namespace).
		Name(pod).
		SubResource("attach").
		Param("container", container)

	req.Param("stdout", "true")
	req.Param("stderr", "true")
	req.Param("stdin", "true")

	executor, err := remotecommand.NewSPDYExecutor(c.config, "POST", req.URL())
	if err != nil {
		return nil, fmt.Errorf("creating attach executor: %w", err)
	}

	return executor, nil
}

func (c *Client) AddEphemeralContainer(ctx context.Context, namespace, podName string, ec *corev1.EphemeralContainer) error {
	pod, err := c.Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("getting pod: %w", err)
	}

	pod.Spec.EphemeralContainers = append(pod.Spec.EphemeralContainers, *ec)

	_, err = c.Pods(namespace).UpdateEphemeralContainers(ctx, podName, pod, metav1.UpdateOptions{})
	if err != nil {
		return fmt.Errorf("adding ephemeral container: %w", err)
	}

	return nil
}
