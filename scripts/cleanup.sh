#!/usr/bin/env bash
# Read-only Agent 365 inventory. The manifest cannot prove ownership of every
# child in the resource group. Preserve all resources and the original receipt.
# Required: PLAN_ONLY=true
# Optional: STATE_FILE (defaults to <lab>/.agent365-lab-state.json)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_DIR="$(dirname "$SCRIPT_DIR")"
STATE_FILE="${STATE_FILE:-$LAB_DIR/.agent365-lab-state.json}"
PLAN_ONLY="${PLAN_ONLY:-false}"
OWNER_MARKER='nine-lives-zero-trust:agent-365-defender-sentinel:v2'
OWNER_TAG='nlzt-owner'
DEPLOYMENT_TAG='nlzt-deployment'
RULE_API_VERSION='2024-03-01'

EXPECTED_RULE_IDS=(
  ai-model-jailbreak-burst
  ai-model-ascii-smuggling
  ai-model-llm-reconnaissance
  ai-model-credential-theft
  ai-model-anomalous-activity
)
EXPECTED_RULE_NAMES=(
  'LAB - Azure AI Model Jailbreak Attempts (burst)'
  'LAB - Azure AI Model ASCII Smuggling'
  'LAB - Azure AI Model LLM Reconnaissance'
  'LAB - Azure AI Model Credential Theft'
  'LAB - Azure AI Model/Application Anomalous Activity'
)

fail() {
  echo "ERROR: $*" >&2
  exit 2
}

# Legacy controls must fail before any Azure reads or deletion preflight.
if [ "${PURGE_KEYVAULT_NAME+x}" = x ] || [ "${CONFIRM_KEYVAULT_PURGE+x}" = x ]; then
  fail 'Automated Key Vault purge is no longer supported. Unset PURGE_KEYVAULT_NAME and CONFIRM_KEYVAULT_PURGE before cleanup; soft-delete retention is preserved.'
fi

# Do not turn a previous live cleanup request into a successful no-op.
[ "$PLAN_ONLY" = 'true' ] || fail 'Cleanup is preview only. Set PLAN_ONLY=true. Child ownership is unverified. No resources were deleted.'

normalize_id() {
  printf '%s' "${1%/}" | tr '[:upper:]' '[:lower:]'
}

for command_name in az jq; do
  command -v "$command_name" >/dev/null 2>&1 || fail "Required command '$command_name' was not found."
done

[ -f "$STATE_FILE" ] || fail "Deployment provenance file '$STATE_FILE' is required. Refusing name-based cleanup."

RULE_IDS_JSON="$(printf '%s\n' "${EXPECTED_RULE_IDS[@]}" | jq -R . | jq -s .)"
RULE_NAMES_JSON="$(printf '%s\n' "${EXPECTED_RULE_NAMES[@]}" | jq -R . | jq -s .)"
jq -e \
  --arg owner "$OWNER_MARKER" \
  --argjson rule_ids "$RULE_IDS_JSON" \
  --argjson rule_names "$RULE_NAMES_JSON" \
  '
    .schema_version == 1 and
    .owner_marker == $owner and
    (.deployment_id | type == "string" and length >= 16) and
    (.tenant_id | type == "string" and length > 0) and
    (.subscription_id | type == "string" and length > 0) and
    (.resource_group_name | type == "string" and length > 0) and
    (.resource_group_id | type == "string" and length > 0) and
    (.sentinel_workspace_id | type == "string" and length > 0) and
    .rule_ids == $rule_ids and
    .rule_display_names == $rule_names
  ' "$STATE_FILE" >/dev/null || fail "Deployment provenance file '$STATE_FILE' is incomplete or incompatible."

DEPLOYMENT_ID="$(jq -er '.deployment_id' "$STATE_FILE")"
TENANT_ID="$(jq -er '.tenant_id' "$STATE_FILE")"
SUBSCRIPTION_ID="$(jq -er '.subscription_id' "$STATE_FILE")"
RESOURCE_GROUP="$(jq -er '.resource_group_name' "$STATE_FILE")"
RESOURCE_GROUP_ID="$(jq -er '.resource_group_id' "$STATE_FILE")"
SENTINEL_WS_ID="$(jq -er '.sentinel_workspace_id' "$STATE_FILE")"

ACCOUNT_JSON="$(az account show --output json)"
ACTIVE_SUBSCRIPTION_ID="$(jq -er '.id' <<< "$ACCOUNT_JSON")"
ACTIVE_TENANT_ID="$(jq -er '.tenantId' <<< "$ACCOUNT_JSON")"
[ "$(normalize_id "$ACTIVE_SUBSCRIPTION_ID")" = "$(normalize_id "$SUBSCRIPTION_ID")" ] || fail "Active subscription '$ACTIVE_SUBSCRIPTION_ID' does not match deployment subscription '$SUBSCRIPTION_ID'."
[ "$(normalize_id "$ACTIVE_TENANT_ID")" = "$(normalize_id "$TENANT_ID")" ] || fail "Active tenant '$ACTIVE_TENANT_ID' does not match deployment tenant '$TENANT_ID'."

EXPECTED_RG_ID="/subscriptions/$SUBSCRIPTION_ID/resourceGroups/$RESOURCE_GROUP"
[ "$(normalize_id "$RESOURCE_GROUP_ID")" = "$(normalize_id "$EXPECTED_RG_ID")" ] || fail 'Recorded resource-group ID is inconsistent with its subscription and name.'

RG_EXISTS="$(az group exists --name "$RESOURCE_GROUP" --subscription "$SUBSCRIPTION_ID" -o tsv)"
case "$RG_EXISTS" in
  true|false) ;;
  *) fail "Could not determine whether resource group '$RESOURCE_GROUP' exists." ;;
esac
if [ "$RG_EXISTS" = 'true' ]; then
  RG_JSON="$(az group show --name "$RESOURCE_GROUP" --subscription "$SUBSCRIPTION_ID" --output json)"
  ACTUAL_RG_ID="$(jq -er '.id' <<< "$RG_JSON")"
  ACTUAL_OWNER="$(jq -r --arg key "$OWNER_TAG" '.tags[$key] // empty' <<< "$RG_JSON")"
  ACTUAL_DEPLOYMENT="$(jq -r --arg key "$DEPLOYMENT_TAG" '.tags[$key] // empty' <<< "$RG_JSON")"
  [ "$(normalize_id "$ACTUAL_RG_ID")" = "$(normalize_id "$RESOURCE_GROUP_ID")" ] || fail 'Live resource-group ID does not match the deployment manifest.'
  [ "$ACTUAL_OWNER" = "$OWNER_MARKER" ] || fail 'Live resource group is missing the exact lab ownership tag.'
  [ "$ACTUAL_DEPLOYMENT" = "$DEPLOYMENT_ID" ] || fail 'Live resource group is missing the exact deployment provenance tag.'
fi

echo 'Checking the recorded Sentinel rule IDs...'
source "$SCRIPT_DIR/rule-inventory.sh"

BILLING_PHASE="$(jq -r '.billing_phase // "unknown"' "$STATE_FILE")"
case "$BILLING_PHASE" in
  attempted|unknown) echo 'WARNING: Billing change is ambiguous. Check subscription activity and the live AI tier with its owner. Cleanup leaves pricing unchanged.' >&2 ;;
  unattempted|confirmed|unchanged) ;;
  *) fail 'Invalid recorded billing phase.' ;;
esac
DEFENDER_ENABLED_BY_LAB="$(jq -r '.defender_ai_enabled_by_lab' "$STATE_FILE")"
if [ "$DEFENDER_ENABLED_BY_LAB" = null ]; then
  fail 'Missing billing receipt. Review the legacy manifest and subscription billing independently.'
fi
case "$DEFENDER_ENABLED_BY_LAB" in true|false) ;; *) fail 'Invalid recorded Defender billing metadata.' ;; esac
if [ "$DEFENDER_ENABLED_BY_LAB" = 'true' ]; then
  PRIOR_TIER="$(jq -er '.defender_ai_prior_tier | strings | select(. == "Free" or . == "Standard")' "$STATE_FILE")"
  echo "This lab enabled subscription-wide Defender for AI Services; prior tier: $PRIOR_TIER."
  echo "Cleanup will not overwrite shared pricing. Review the current state and other workloads before any manual restoration."
fi

RULES_JSON="$(fetch_all_rules)"

MATCHING_RULE_COUNT=0
for index in "${!EXPECTED_RULE_IDS[@]}"; do
  rule_id="${EXPECTED_RULE_IDS[$index]}"
  expected_name="${EXPECTED_RULE_NAMES[$index]}"
  ownership_text="[Owner: $OWNER_MARKER; Deployment: $DEPLOYMENT_ID]"
  id_count="$(jq --arg id "$rule_id" '[.value[] | select((.name // "") == $id)] | length' <<< "$RULES_JSON")"
  [ "$id_count" -le 1 ] || fail "Sentinel returned duplicate resources for rule ID '$rule_id'."
  if [ "$id_count" -eq 0 ]; then
    echo "  Already absent: $rule_id"
    continue
  fi

  actual_name="$(jq -r --arg id "$rule_id" '.value[] | select(.name == $id) | .properties.displayName // ""' <<< "$RULES_JSON")"
  actual_description="$(jq -r --arg id "$rule_id" '.value[] | select(.name == $id) | .properties.description // ""' <<< "$RULES_JSON")"
  [ "$actual_name" = "$expected_name" ] || fail "Rule '$rule_id' has an unexpected display name. No resources were deleted."
  [[ "$actual_description" == *"$ownership_text"* ]] || fail "Rule '$rule_id' is not owned by deployment '$DEPLOYMENT_ID'. No resources were deleted."
  MATCHING_RULE_COUNT=$((MATCHING_RULE_COUNT + 1))
done

MODEL_PRESENT='not checked'
if [ "$RG_EXISTS" = 'true' ]; then
  jq -e '[.ai_model_deployment_name, .ai_services_name, .ai_services_id] | all(type == "string" and length > 0)' "$STATE_FILE" >/dev/null || fail 'Legacy or partial model ownership metadata: no resources were deleted. While the owned resource group exists, review its exact AI account and model deployment manually and restore verified ownership fields before retrying. Do not guess or adopt model names.'
  AI_NAME="$(jq -er '.ai_services_name' "$STATE_FILE")"
  AI_ID="$(jq -er '.ai_services_id' "$STATE_FILE")"
  RECORDED_MODEL="$(jq -er '.ai_model_deployment_name' "$STATE_FILE")"
  [[ "$AI_NAME" =~ ^agent365ais[a-z0-9]{6}$ ]] || fail 'Invalid AI account ownership name.'
  [[ "$RECORDED_MODEL" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || fail 'Invalid model deployment ownership name.'
  [ "$(normalize_id "$AI_ID")" = "$(normalize_id "$RESOURCE_GROUP_ID/providers/Microsoft.CognitiveServices/accounts/$AI_NAME")" ] || fail 'AI account is outside the owned group.'
  DEPLOYMENTS="$(az cognitiveservices account deployment list --resource-group "$RESOURCE_GROUP" --name "$AI_NAME" --subscription "$SUBSCRIPTION_ID" --output json)"
  jq -e 'type == "array"' <<< "$DEPLOYMENTS" >/dev/null || fail 'Invalid model deployment inventory.'
  MODEL_COUNT="$(jq --arg name "$RECORDED_MODEL" '[.[] | select(.name == $name)] | length' <<< "$DEPLOYMENTS")"
  [ "$MODEL_COUNT" -le 1 ] || fail 'Ambiguous model deployment inventory.'
  if [ "$MODEL_COUNT" -eq 1 ]; then MODEL_PRESENT=true; else MODEL_PRESENT=false; fi
fi

cat <<PLAN

Read-only preview complete. PLAN_ONLY=true. No resources were deleted.
Deployment ID: $DEPLOYMENT_ID
Matching rules present: $MATCHING_RULE_COUNT
Recorded resource group present: $RG_EXISTS
Matching model name present: $MODEL_PRESENT
State retained: $STATE_FILE
Child ownership is unverified. Automatic cleanup is disabled.
Review each resource, rule, dependency and ongoing charge with the owner.
PLAN
