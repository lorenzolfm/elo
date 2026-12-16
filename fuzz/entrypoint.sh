if [ -n "${GARIMPO_KIND:-}" ] || [ -n "${GARIMPO_RUN_ID:-}" ] ||
  [ -n "${GARIMPO_PROJECT:-}" ] || [ -n "${GARIMPO_TARGET:-}" ] ||
  [ -n "${GARIMPO_COMMIT_SHA:-}" ] || [ -n "${GARIMPO_COMMIT_REF:-}" ] ||
  [ -n "${GARIMPO_TIME_BUDGET_SECONDS:-}" ] || [ -n "${GARIMPO_SEED_CORPUS_DIR:-}" ] ||
  [ -n "${GARIMPO_DATA_DIR:-}" ]; then
  exec garimpo-job-run "$@"
fi
if [ "$#" -gt 0 ] && { [ "$1" = "--" ] || [[ "$1" == /* ]]; }; then
  exec garimpo-job-run "$@"
fi
exec session "$@"
