import { z } from 'zod';

// Internal readiness schema: bounded targets for approved operational policy, NOT
// statutory deadlines. An absent/unknown policy cannot enable release. Urgent
// cases require immediate escalation; no numeric grace period is modeled.
const policyVersion=z.string().trim().min(1).max(80).regex(/^[A-Za-z0-9_.-]+$/);
const positiveInteger=(max)=>z.number().int().min(1).max(max);
export const moderationOperationsApprovalSchema=z.strictObject({
 approved:z.literal(true),policyVersion,
 ordinaryTriageTargetMinutes:positiveInteger(43200),
 appealFilingWindowDays:positiveInteger(365),
 appealResponseTargetDays:positiveInteger(365),
 urgentEscalationImmediate:z.literal(true),
 coverageConfirmed:z.literal(true),formalIdentityReviewTested:z.literal(true),
 technicalReferenceTested:z.literal(true),noticeDeliveryTested:z.literal(true),
 authorityWorkflowTested:z.literal(true),appealWorkflowTested:z.literal(true),
 abusePolicyReviewed:z.literal(true),retentionPolicyReviewed:z.literal(true)
});
