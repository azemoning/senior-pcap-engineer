package resolver

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"

	"github.com/gobwas/glob"
)

type PodTarget struct {
	Name          string
	Namespace     string
	Node          string
	ContainerName string
}

type Opts struct {
	Namespace     string
	LabelSelector string
	PodGlob       string
	ServiceName   string
}

type K8sClient interface {
	Pods(namespace string) corev1client.PodInterface
	Services(namespace string) corev1client.ServiceInterface
	Endpoints(namespace string) corev1client.EndpointsInterface
}

type Resolver struct {
	client K8sClient
}

func New(client K8sClient) *Resolver {
	return &Resolver{client: client}
}

func (r *Resolver) Resolve(ctx context.Context, opts Opts) ([]PodTarget, error) {
	var candidates []PodTarget

	if opts.ServiceName != "" {
		pods, err := r.resolveService(ctx, opts.Namespace, opts.ServiceName)
		if err != nil {
			return nil, fmt.Errorf("resolving service %s: %w", opts.ServiceName, err)
		}
		candidates = pods
	} else {
		podList, err := r.client.Pods(opts.Namespace).List(ctx, metav1.ListOptions{
			LabelSelector: opts.LabelSelector,
		})
		if err != nil {
			return nil, fmt.Errorf("listing pods: %w", err)
		}

		for _, pod := range podList.Items {
			if pod.Status.Phase == corev1.PodRunning {
				candidates = append(candidates, podToTarget(pod))
			}
		}
	}

	if opts.PodGlob != "" {
		g, err := glob.Compile(opts.PodGlob)
		if err != nil {
			return nil, fmt.Errorf("invalid pod glob %q: %w", opts.PodGlob, err)
		}

		var filtered []PodTarget
		for _, target := range candidates {
			if g.Match(target.Name) {
				filtered = append(filtered, target)
			}
		}
		candidates = filtered
	}

	candidates = deduplicate(candidates)

	return candidates, nil
}

func (r *Resolver) resolveService(ctx context.Context, namespace, serviceName string) ([]PodTarget, error) {
	endpoints, err := r.client.Endpoints(namespace).Get(ctx, serviceName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("getting endpoints: %w", err)
	}

	var targets []PodTarget
	for _, subset := range endpoints.Subsets {
		for _, addr := range subset.Addresses {
			if addr.TargetRef != nil && addr.TargetRef.Kind == "Pod" {
				pod, err := r.client.Pods(namespace).Get(ctx, addr.TargetRef.Name, metav1.GetOptions{})
				if err != nil {
					continue
				}
				if pod.Status.Phase == corev1.PodRunning {
					targets = append(targets, podToTarget(*pod))
				}
			}
		}
	}

	return targets, nil
}

func podToTarget(pod corev1.Pod) PodTarget {
	containerName := ""
	if len(pod.Spec.Containers) > 0 {
		containerName = pod.Spec.Containers[0].Name
	}
	return PodTarget{
		Name:          pod.Name,
		Namespace:     pod.Namespace,
		Node:          pod.Spec.NodeName,
		ContainerName: containerName,
	}
}

func deduplicate(targets []PodTarget) []PodTarget {
	seen := make(map[string]bool)
	var result []PodTarget
	for _, t := range targets {
		key := t.Namespace + "/" + t.Name
		if !seen[key] {
			seen[key] = true
			result = append(result, t)
		}
	}
	return result
}
