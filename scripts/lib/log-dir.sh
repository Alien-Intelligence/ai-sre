# shellcheck shell=bash
# Checking, before the running session is stopped, that the channels can write their log.
#
# Every channel appends to SRE_LOG_DIR/channels.log and exits 1 when it cannot (channel-log.ts).
# start-agent.sh would only see that as a port left unbound 15 to 30 seconds after it had killed
# the working session (and slack-sre has no port to wait for), with pm2 restarting it in a loop
# and nobody told. Checked here first, the reason goes to the log and the team channel and the
# running session is left alone.
#
# Same rule as channel-log.ts: SRE_LOG_DIR when set and not empty, else /var/log/sre-agent; it
# must exist, be a directory and be writable by this user, and so must channels.log if it exists.

# channel_log_dir_problem: what is wrong with the log directory, empty when it is usable.
channel_log_dir_problem() {
  local dir="${SRE_LOG_DIR:-/var/log/sre-agent}"
  if [ ! -e "$dir" ]; then
    printf 'the log directory %s does not exist' "$dir"
  elif [ ! -d "$dir" ]; then
    printf 'the log path %s is not a directory' "$dir"
  elif [ ! -w "$dir" ] || [ ! -x "$dir" ]; then
    printf 'the log directory %s is not writable by %s' "$dir" "$(id -un)"
  elif [ -e "$dir/channels.log" ] && [ ! -w "$dir/channels.log" ]; then
    printf 'the log file %s/channels.log is not writable by %s' "$dir" "$(id -un)"
  fi
}
