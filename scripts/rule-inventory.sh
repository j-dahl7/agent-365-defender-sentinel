#!/usr/bin/env bash
# Shared by deployment and preview. Every authenticated read must stay on
# the same public ARM collection, even if a response contains a continuation.
fetch_all_rules() {
  local workspace="${SENTINEL_WS_ID%/}"
  local scope="/subscriptions/$SUBSCRIPTION_ID/resourceGroups/"
  [[ "$(normalize_id "$workspace")" =~ ^/subscriptions/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}/resourcegroups/[a-z0-9_()-][a-z0-9_.()-]*/providers/microsoft\.operationalinsights/workspaces/[a-z0-9][a-z0-9-]*$ ]] ||
    fail 'Invalid Sentinel workspace resource ID.'
  [[ "$(normalize_id "$workspace")" == "$(normalize_id "$scope")/"* ]] ||
    fail 'The Sentinel workspace is in a different subscription.'
  local collection="https://management.azure.com$workspace/providers/Microsoft.SecurityInsights/alertRules"
  local page_url="$collection?api-version=$RULE_API_VERSION"
  local page_json next_url seen_url
  local all_values='[]'
  local seen=()
  while [ -n "$page_url" ]; do
    [ "${#seen[@]}" -lt 100 ] || fail 'Sentinel analytics-rule pagination exceeded 100 pages.'
    for seen_url in "${seen[@]+"${seen[@]}"}"; do
      [ "$page_url" != "$seen_url" ] || fail 'Sentinel repeated an inventory URL.'
    done
    seen+=("$page_url")
    page_json="$(az rest --method GET --url "$page_url" --output json)" ||
      fail 'Could not read the Sentinel rule inventory.'
    jq -es --arg prefix "$collection?" '
      length == 1 and (.[0] |
        type == "object" and (.value | type == "array") and
        all(.value[]; type == "object" and (.name | type == "string" and length > 0)
          and (.properties | type == "object")) and
        (.nextLink == null or (.nextLink |
          type == "string" and length <= 8192 and length > ($prefix | length) and
          startswith($prefix) and (test("[[:space:][:cntrl:]#]") | not) and
          (contains("\\") | not))))
    ' <<< "$page_json" >/dev/null || fail 'Invalid Sentinel inventory or continuation.'
    all_values="$(printf '%s\n' "$all_values" "$page_json" | jq -cs '.[0] + .[1].value')" ||
      fail 'Could not assemble the Sentinel rule inventory.'
    next_url="$(jq -r '.nextLink // empty' <<< "$page_json")" || fail 'Invalid Sentinel continuation.'
    page_url="$next_url"
  done
  jq -c '{value: .}' <<< "$all_values"
}
