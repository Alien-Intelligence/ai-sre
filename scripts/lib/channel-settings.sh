# shellcheck shell=bash
# Checking, before the running session is stopped, that .env holds every setting a webhook
# or Slack channel refuses to start without.
#
# A channel missing one of them exits before it binds its port. start-agent.sh would only
# see that as a port left unbound 15 to 30 seconds later, after it had already killed the
# working session, with the reason in the channel's MCP log rather than pm2's. Since 0.4.0
# the Trivy channel also needs the Jira credentials, which a VM upgraded in place does not
# have yet. Checked here first, the missing names go to the log and the team channel, and
# the session that is running is left alone. Since 0.5.0 the SigNoz channel needs the Rundeck
# endpoint and token for sentinel's remediable alerts, which a VM upgraded in place lacks too.
# Since 0.17.0 the operators and the KEDB approvers are not settings any more: they are the tracked
# channels/operators.json (operator_roster_problem below).
# Since 0.12.0 the SigNoz channel also files the SDS issue of a ticket-kind alert group (the
# same Jira credentials the Trivy channel uses).
#
# Presence only: each channel still validates the values itself. channel-settings.test.ts
# keeps this list in step with what the channels require.

REQUIRED_CHANNEL_SETTINGS=(
  # signoz-webhook; it runs sentinel's remediable alerts on VM-A's Rundeck itself; and files SDS issues in Jira (JIRA_* below)
  SIGNOZ_WEBHOOK_TOKEN
  RUNDECK_URL
  RUNDECK_API_TOKEN
  # slack-sre (it also files the SDS issue of an escalated legacy critical, JIRA_* below); trivy-webhook posts with the same bot and channel
  SLACK_BOT_TOKEN
  SLACK_APP_TOKEN
  SRE_SLACK_CHANNEL
  # trivy-webhook
  TRIVY_WEBHOOK_TOKEN
  JIRA_BASE_URL
  JIRA_USER_EMAIL
  JIRA_API_TOKEN
)

# missing_channel_settings: the names in REQUIRED_CHANNEL_SETTINGS that are unset or blank,
# separated by spaces; empty when none is missing.
missing_channel_settings() {
  local name missing=()
  for name in "${REQUIRED_CHANNEL_SETTINGS[@]}"; do
    [[ "${!name:-}" =~ [^[:space:]] ]] || missing+=("$name")
  done
  printf '%s' "${missing[*]}"
}

# operator_roster_problem: what is wrong with the operator roster, empty when it is usable. The
# roster is the tracked channels/operators.json since 0.17.0. Each channel exits 1 when the file is
# unreadable or invalid, or while the old SRE_OPERATORS / SRE_KEDB_APPROVERS (or a path override) is
# set, and start-agent.sh would learn that only after it had killed the working session. So the
# channels' own check (channels/check-operators.ts: the same loader) runs here first. Needs SRE_DIR,
# the agent's directory, and bun on PATH.
operator_roster_problem() {
  local out
  if ! out="$(cd "${SRE_DIR:?}" && bun channels/check-operators.ts 2>&1)"; then
    printf '%s' "${out:-the operator roster check (channels/check-operators.ts) failed without a message}"
  fi
}
