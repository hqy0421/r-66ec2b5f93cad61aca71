package v1alpha1

import (
	"context"
	"fmt"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	quotav1alpha1 "github.com/powerhome/pac-quota-controller/api/v1alpha1"
	"github.com/powerhome/pac-quota-controller/pkg/kubernetes/quota"
	"github.com/powerhome/pac-quota-controller/pkg/kubernetes/storage"
	"github.com/powerhome/pac-quota-controller/pkg/kubernetes/usage"
)

// PersistentVolumeClaimWebhook handles webhook requests for PersistentVolumeClaim resources
type PersistentVolumeClaimWebhook struct {
	crqClient *quota.CRQClient
	logger    *zap.Logger
}

// NewPersistentVolumeClaimWebhook creates a new PersistentVolumeClaimWebhook
func NewPersistentVolumeClaimWebhook(
	crqClient *quota.CRQClient,
	logger *zap.Logger,
) *PersistentVolumeClaimWebhook {
	if logger == nil {
		logger = zap.NewNop()
	}
	logger = logger.Named("pvc-webhook")
	return &PersistentVolumeClaimWebhook{
		crqClient: crqClient,
		logger:    logger,
	}
}

// Handle handles the webhook request for PersistentVolumeClaim
func (h *PersistentVolumeClaimWebhook) Handle(c *gin.Context) {
	runWebhook(c, h.logger, webhookConfig{
		name:             "persistentvolumeclaim",
		expectedGVK:      &metav1.GroupVersionKind{Group: "", Version: "v1", Kind: "PersistentVolumeClaim"},
		requireNamespace: true,
	}, h.validate)
}

// validate decodes the admission request and hands it to validateOperation.
// Warnings returned by validateOperation are plumbed by runWebhook into
// AdmissionResponse.Warnings on both allowed and denied responses.
func (h *PersistentVolumeClaimWebhook) validate(
	ctx context.Context,
	req *admissionv1.AdmissionRequest,
) ([]string, error) {
	switch req.Operation {
	case admissionv1.Create, admissionv1.Update:
	default:
		return nil, unsupportedOperationError(req.Operation, "PersistentVolumeClaim")
	}

	var pvc corev1.PersistentVolumeClaim
	if err := decodeAdmissionObject(req.Object.Raw, &pvc, "PersistentVolumeClaim"); err != nil {
		return nil, err
	}

	var oldPVC *corev1.PersistentVolumeClaim
	if req.Operation == admissionv1.Update && len(req.OldObject.Raw) > 0 {
		var p corev1.PersistentVolumeClaim
		if err := decodeAdmissionObject(req.OldObject.Raw, &p, "PersistentVolumeClaim"); err != nil {
			return nil, err
		}
		oldPVC = &p
	}

	return h.validateOperation(ctx, &pvc, oldPVC, req.Operation)
}

// validateOperation evaluates every quota limit a PVC touches — global
// storage, storage-class storage, PVC count, and storage-class PVC count —
// against a single CRQ snapshot, and reports all conflicts at once:
//   - Blocking: any confirmed exceed rejects the whole request; the error
//     lists every violation so the caller can fix them in one pass.
//   - ReportOnly: the request is admitted and every violation is returned as
//     a warning.
//   - Either way, resources whose usage is missing from the CRQ status are
//     surfaced as "usage unknown" warnings without masking confirmed
//     violations on other resources.
func (h *PersistentVolumeClaimWebhook) validateOperation(
	ctx context.Context,
	pvc *corev1.PersistentVolumeClaim,
	oldPVC *corev1.PersistentVolumeClaim,
	op admissionv1.Operation,
) ([]string, error) {
	// Resolve the CRQ once so every capacity and count check below is
	// evaluated against the same effective quota snapshot.
	crq := resolveCRQForNamespace(ctx, h.crqClient, h.logger, pvc.Namespace)
	if crq == nil {
		return nil, nil
	}

	correlationID := quota.GetCorrelationID(ctx)
	storageDelta := storage.GetPVCStorageRequest(pvc)
	if oldPVC != nil {
		storageDelta.Sub(storage.GetPVCStorageRequest(oldPVC))
	}

	type check struct {
		resource corev1.ResourceName
		quantity resource.Quantity
		errFmt   string
	}
	// The checks run in a fixed order — global storage, storage-class storage,
	// PVC count, storage-class PVC count — so the conflicts reported for one
	// request are complete and their order is stable.
	checks := []check{
		{usage.ResourceRequestsStorage, storageDelta, "ClusterResourceQuota storage validation failed: %s"},
	}
	if pvc.Spec.StorageClassName != nil && *pvc.Spec.StorageClassName != "" {
		storageClass := *pvc.Spec.StorageClassName
		checks = append(checks, check{
			corev1.ResourceName(fmt.Sprintf("%s.storageclass.storage.k8s.io/requests.storage", storageClass)),
			storageDelta,
			fmt.Sprintf("ClusterResourceQuota storage class '%s' storage validation failed: %%s", storageClass),
		})
	}
	// Count checks only apply on Create; Update never adds or removes a PVC.
	if oldPVC == nil {
		checks = append(checks, check{
			usage.ResourcePersistentVolumeClaims, oneQuantity,
			"ClusterResourceQuota PVC count validation failed: %s",
		})
		if pvc.Spec.StorageClassName != nil && *pvc.Spec.StorageClassName != "" {
			storageClass := *pvc.Spec.StorageClassName
			checks = append(checks, check{
				corev1.ResourceName(fmt.Sprintf("%s.storageclass.storage.k8s.io/persistentvolumeclaims", storageClass)),
				oneQuantity,
				fmt.Sprintf("ClusterResourceQuota storage class '%s' PVC count validation failed: %%s", storageClass),
			})
		}
	}

	reportOnly := crq.Spec.EnforcementMode == quotav1alpha1.EnforcementModeReportOnly
	var findings, violations, unknowns []string
	for _, c := range checks {
		// Skip zero-or-negative deltas: API rejects PVC shrink in practice, but
		// tests can inject one and we don't want to charge negative quota.
		if c.quantity.Sign() <= 0 {
			continue
		}
		eval := evaluateCRQStatusUsage(crq, c.resource, c.quantity, h.logger, correlationID)
		switch {
		case eval.exceeded:
			msg := fmt.Sprintf(c.errFmt, eval.detail)
			if reportOnly {
				msg += " (admitted: enforcementMode=ReportOnly)"
			}
			findings = append(findings, msg)
			violations = append(violations, msg)
		case eval.unknown:
			// Fail open on missing usage, but say so explicitly — and never
			// let an unknown hide another resource's confirmed violation.
			msg := fmt.Sprintf(
				"ClusterResourceQuota '%s' has no recorded usage for %s: current usage unknown, limit not enforced",
				crq.Name, c.resource)
			findings = append(findings, msg)
			unknowns = append(unknowns, msg)
		}
	}

	if len(violations) > 0 && !reportOnly {
		// Blocking: any confirmed exceed rejects the whole request. The error
		// lists every violation; unknown-usage gaps ride along as warnings.
		return unknowns, fmt.Errorf("admission denied by ClusterResourceQuota '%s': %s",
			crq.Name, strings.Join(violations, "; "))
	}

	// ReportOnly (or no violations): the request is admitted and every finding
	// — confirmed exceed or unknown usage — is returned as a warning.
	logValidationPassed(h.logger, "PVC", pvc.Namespace, op,
		zap.String("pvc", pvc.Name),
		zap.String("storage_delta", storageDelta.String()))
	return findings, nil
}
