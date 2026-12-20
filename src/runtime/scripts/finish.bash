# Keeps the state that a call saved, and prints the shell's working directory.
#
# Usage: bash -c <this script> bash <call ID>

# The command may have deleted the directory. The next call needs it.
mkdir -p /run/elytra 2> /dev/null
cd /run/elytra 2> /dev/null || {
  printf %s /workspace
  exit
}

if [[ -f $1.cwd ]]; then
  mv -fT "$1.env" env && mv -fT "$1.cwd" cwd
fi
if [[ -f cwd ]]; then
  cat cwd
else
  printf %s /workspace
fi
