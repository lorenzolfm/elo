if [ -n "${GARIMPO_KIND:-}" ] || [ -n "${GARIMPO_RUN_ID:-}" ] ||
  [ -n "${GARIMPO_PROJECT:-}" ] || [ -n "${GARIMPO_TARGET:-}" ]; then
  exec garimpo-job-run "$@"
fi
if [ "$#" -gt 0 ] && [[ "$1" == /* ]]; then
  exec garimpo-job-run "$@"
fi
exec session "$@"
