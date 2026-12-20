# Restores the state that earlier calls left, and arranges for it to be saved.
#
# `DRIVER` in `shell.rs` evaluates this before the command, in the same shell.
# Only builtins are used, because the command may have changed `PATH`, or
# exported more than a new process can be given.

# Writes the state to temporary files. `finish.bash` puts them in place unless
# the call was killed. The working directory comes last, as a sign that both are
# complete.
__elytra_save() {
  builtin export -n ELYTRA_CALL
  { builtin export -p >| "/run/elytra/$1.env" &&
    builtin printf %s "$PWD" >| "/run/elytra/$1.cwd"; } 2> /dev/null ||
    builtin echo "elytra: couldn't save the working directory and variables" >&2
}

# Runs after the command, unless it exited. The command may have replaced the
# trap, so this can't rely on it.
__elytra_finish() {
  [[ $(builtin trap -p EXIT) == *__elytra_save* ]] || __elytra_save "$ELYTRA_CALL"
  builtin exit "$1"
}

__elytra_call=$ELYTRA_CALL
__elytra_missing=
if [[ -f /run/elytra/cwd && -f /run/elytra/env ]]; then
  IFS= read -r -d '' __elytra_cwd < /run/elytra/cwd
  # Variables that an earlier call unset must not come back.
  while IFS='=' read -r -d '' __elytra_name _; do
    unset -v "$__elytra_name"
  done < /proc/self/environ
  cd -- "$__elytra_cwd" 2> /dev/null || __elytra_missing=$__elytra_cwd
  # `cd` just set this. It has no value if no call has used `cd` yet.
  unset -v OLDPWD
  . /run/elytra/env 2> /dev/null
else
  cd /workspace 2> /dev/null || __elytra_missing=/workspace
fi
if [[ -n $__elytra_missing ]]; then
  cd /workspace 2> /dev/null || cd /
  echo "elytra: $__elytra_missing is gone; the working directory is now $PWD" >&2
fi
export ELYTRA_CALL=$__elytra_call

# The options may be anything by the time the trap runs. Tracing is turned off
# without leaving a trace of that.
trap "{ set +evx; } 2> /dev/null; __elytra_save $__elytra_call" EXIT
unset -v __elytra_call __elytra_cwd __elytra_missing __elytra_name
