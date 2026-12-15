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
  # slack-sre; trivy-webhook posts with the same bot and channel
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
# roster is the tracked channels/operators.json since 0.17.0. Each channel refuses to start when
# the file is unreadable, or while the old SRE_OPERATORS / SRE_KEDB_APPROVERS is still set (a
# leftover would silently differ from what was reviewed), and start-agent.sh would learn that only
# after it had killed the working session. Presence only: the channels validate the content.
# Needs SRE_DIR, the agent's directory.
operator_roster_problem() {
  local file="${SRE_OPERATORS_FILE:-${SRE_DIR:?}/channels/operators.json}" name stale=()
  for name in SRE_OPERATORS SRE_KEDB_APPROVERS; do
    [ -z "${!name+x}" ] || stale+=("$name")
  done
  if [ "${#stale[@]}" -gt 0 ]; then
    printf '.env still sets %s, which the operator roster channels/operators.json replaced and the channels now refuse' "${stale[*]}"
  elif [ ! -r "$file" ]; then
    printf 'the operator roster %s is missing or unreadable' "$file"
  fi
}
