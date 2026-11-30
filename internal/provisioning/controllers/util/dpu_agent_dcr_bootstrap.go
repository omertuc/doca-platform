package util

import (
	"context"
	"fmt"
	"strings"

	dpuservicev1alpha1 "github.com/nvidia/doca-platform/api/dpuservice/v1alpha1"
	provisioningv1 "github.com/nvidia/doca-platform/api/provisioning/v1alpha1"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// DPUAgentBootstrapCredentialModeForDPU follows DPF's labels from a DPU to its
// DPUSet and then to the DPUDeployment. DPUs outside a DPUDeployment use the
// default bootstrap-token behavior.
func DPUAgentBootstrapCredentialModeForDPU(ctx context.Context, c client.Client, dpu *provisioningv1.DPU) (dpuservicev1alpha1.DPUAgentBootstrapCredentialMode, error) {
	dpuSetName := dpu.Labels[DPUSetNameLabel]
	if dpuSetName == "" {
		return "", nil
	}
	dpuSetNamespace := dpu.Labels[DPUSetNamespaceLabel]
	if dpuSetNamespace == "" {
		dpuSetNamespace = dpu.Namespace
	}

	dpuSet := &provisioningv1.DPUSet{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: dpuSetNamespace, Name: dpuSetName}, dpuSet); err != nil {
		return "", fmt.Errorf("getting DPUSet %s/%s for DPU %s/%s: %w", dpuSetNamespace, dpuSetName, dpu.Namespace, dpu.Name, err)
	}

	parent := dpuSet.Labels[dpuservicev1alpha1.ParentDPUDeploymentNameLabel]
	if parent == "" {
		return "", nil
	}
	deploymentNamespace, deploymentName, ok := strings.Cut(parent, "_")
	if !ok || deploymentNamespace == "" || deploymentName == "" {
		return "", fmt.Errorf("invalid DPUDeployment label value %q on DPUSet %s/%s", parent, dpuSet.Namespace, dpuSet.Name)
	}

	deployment := &dpuservicev1alpha1.DPUDeployment{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: deploymentNamespace, Name: deploymentName}, deployment); err != nil {
		return "", fmt.Errorf("getting DPUDeployment %s/%s for DPU %s/%s: %w", deploymentNamespace, deploymentName, dpu.Namespace, dpu.Name, err)
	}
	return deployment.Spec.DPUs.DPUAgentBootstrapCredentialMode, nil
}

// DPUAgentBootstrapKubeconfigFromDCR returns the kubeconfig from the Ready DCR
// controlled by this DPU. found=false means the DCR has not been created yet.
func DPUAgentBootstrapKubeconfigFromDCR(ctx context.Context, c client.Client, dpu *provisioningv1.DPU) ([]byte, bool, error) {
	requests := &dpuservicev1alpha1.DPUServiceCredentialRequestList{}
	if err := c.List(ctx, requests, client.InNamespace(dpu.Namespace)); err != nil {
		return nil, false, fmt.Errorf("listing DPU Agent DCRs for DPU %s/%s: %w", dpu.Namespace, dpu.Name, err)
	}

	var request *dpuservicev1alpha1.DPUServiceCredentialRequest
	for i := range requests.Items {
		candidate := &requests.Items[i]
		owner := metav1.GetControllerOf(candidate)
		if owner == nil || owner.APIVersion != provisioningv1.GroupVersion.String() || owner.Kind != provisioningv1.DPUKind || owner.UID != dpu.UID {
			continue
		}
		if request != nil {
			return nil, true, fmt.Errorf("multiple DPU Agent DCRs are controlled by DPU %s/%s", dpu.Namespace, dpu.Name)
		}
		request = candidate
	}
	if request == nil || !apimeta.IsStatusConditionTrue(request.Status.Conditions, "Ready") {
		return nil, false, nil
	}
	if request.Spec.Type != dpuservicev1alpha1.SecretTypeKubeconfig {
		return nil, true, fmt.Errorf("DPU Agent DCR %s/%s is not a kubeconfig request", request.Namespace, request.Name)
	}

	secretNamespace := request.Spec.Secret.GetNamespace()
	if secretNamespace == "" {
		secretNamespace = request.Namespace
	}
	if request.Spec.Secret.Name == "" || secretNamespace != request.Namespace {
		return nil, true, fmt.Errorf("DPU Agent DCR %s/%s must name a Secret in its namespace", request.Namespace, request.Name)
	}
	secret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: secretNamespace, Name: request.Spec.Secret.Name}, secret); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, false, nil
		}
		return nil, true, fmt.Errorf("getting DPU Agent DCR Secret %s/%s: %w", secretNamespace, request.Spec.Secret.Name, err)
	}
	kubeconfig := secret.Data["kubeconfig"]
	if len(kubeconfig) == 0 {
		return nil, true, fmt.Errorf("DPU Agent DCR Secret %s/%s has no kubeconfig data", secretNamespace, secret.Name)
	}
	return kubeconfig, true, nil
}
