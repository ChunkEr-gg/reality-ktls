#!/usr/bin/env bash
# Sourced by run.sh. Each service runs in the foreground as a job of that shell.
wait_port() {
  local port=$1 pid=$2 i
  for ((i = 0; i < 100; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "helper $pid exited before port $port was ready" >&2
      return 1
    fi
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      kill -0 "$pid" 2>/dev/null && return 0
    fi
    sleep 0.1
  done
  echo "port $port never opened" >&2
  return 1
}

stop_jobs() {
  local pid signal=$1 i
  # Query the shell again before escalating. Never trust old pid files.
  for pid in $(jobs -pr; jobs -ps); do
    [[ $pid =~ ^[1-9][0-9]*$ && $pid -gt 1 ]] || continue
    # Let faketime reap its own child.
    if [[ $pid == "${SKEW_PID:-}" ]] && pkill -"$signal" -P "$pid" 2>/dev/null; then
      continue
    fi
    kill -s "$signal" "$pid" 2>/dev/null
  done
  for ((i = 0; i < 40; i++)); do
    [[ -z $(jobs -pr; jobs -ps) ]] && return 0
    sleep 0.05
  done
  return 1
}

cleanup() {
  local status=0
  trap '' HUP INT TERM
  if ! stop_jobs TERM; then
    echo "forcing shutdown of unresponsive e2e helpers: $(jobs -pr; jobs -ps)" >&2
    stop_jobs KILL
    status=1
  fi
  flock -u 9 || return 1
  return "$status"
}
