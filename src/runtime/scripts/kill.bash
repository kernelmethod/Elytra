# Stops everything that a call started and discards the state it saved.
#
# Usage: bash -c <this script> bash <call ID> <process group> <grace period in
# tenths of a second>

call=$1 group=$2 grace=$3

kill -TERM -- "-$group" 2> /dev/null
for ((i = 0; i < grace; i++)); do
  kill -0 -- "-$group" 2> /dev/null || break
  sleep 0.1
done

# Children that moved to another process group still have the call's marker.
# Keep looking until there are none, because they may be starting new ones.
for ((i = 0; i < 100; i++)); do
  kill -KILL -- "-$group" 2> /dev/null
  mapfile -t marked < <(grep -lzsx "ELYTRA_CALL=$call" /proc/[0-9]*/environ)
  if [[ ${#marked[@]} == 0 ]] && ! kill -0 -- "-$group" 2> /dev/null; then
    rm -f "/run/elytra/$call.env" "/run/elytra/$call.cwd"
    exit 0
  fi
  for file in "${marked[@]}"; do
    process=${file#/proc/}
    kill -KILL "${process%/environ}" 2> /dev/null
  done
  sleep 0.02
done
exit 1
