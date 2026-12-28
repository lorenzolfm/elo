umask 077

readonly SEGMENT_BYTES_MAX=255
readonly PATH_BYTES_MAX=4096
readonly CRASH_KIND_BYTES_MAX=9
readonly SHA256_HEX_LEN=64
readonly LOG_TAIL_BYTES_MAX=1048576
readonly CRASH_ARTIFACTS_MAX=4096
readonly CORPUS_FILES_MAX=100000
readonly MUTATION_DIFFS_MAX=100000
readonly MUTATION_DIFF_DEPTH_MAX=4
readonly WAIT_INTERRUPTS_MAX=1024
readonly HELPER_WAIT_POLLS_MAX=50
readonly RUN_NONCE_BYTES=16

die() {
  local code="$1"
  shift
  printf 'garimpo-job-run: %s\n' "$*" >&2
  exit "$code"
}

validate_segment() {
  local LC_ALL=C
  local name="$1" value="$2"
  [ -n "$name" ] || die 1 "internal invariant: empty segment name"
  if [ -z "$value" ]; then
    die 64 "$name must not be empty"
  fi
  if [ "${#value}" -gt "$SEGMENT_BYTES_MAX" ]; then
    die 64 "$name exceeds $SEGMENT_BYTES_MAX bytes"
  fi
  if [[ "$value" =~ [[:space:][:cntrl:]] ]]; then
    die 64 "$name contains whitespace or control characters"
  fi
  if [[ "$value" == *".."* ]] || [[ "$value" == *"/"* ]] || [[ "$value" == *"\\"* ]]; then
    die 64 "$name contains forbidden path characters: $value"
  fi
  if [[ ! "$value" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    die 64 "$name is not a valid path segment: $value"
  fi
}

normalize_abs_dir() {
  local LC_ALL=C
  local name="$1" value="$2"
  [ -n "$name" ] || die 1 "internal invariant: empty directory variable name"
  if [ -z "$value" ]; then
    die 64 "$name must not be empty"
  fi
  if [ "${#value}" -gt "$PATH_BYTES_MAX" ]; then
    die 64 "$name exceeds $PATH_BYTES_MAX bytes"
  fi
  if [[ "$value" =~ [[:space:][:cntrl:]] ]] || [[ "$value" == *"\\"* ]]; then
    die 64 "$name contains whitespace, control characters, or backslashes"
  fi
  if [[ "$value" != /* ]]; then
    die 64 "$name must be an absolute path: $value"
  fi
  if [[ "$value" == *"//"* ]]; then
    die 64 "$name contains empty segments: $value"
  fi
  if [ "$value" = "/" ]; then
    die 64 "$name must not be /"
  fi
  if [[ "$value" == */ ]]; then
    value="${value%/}"
  fi
  if [ -z "$value" ] || [ "$value" = "/" ]; then
    die 64 "$name must not be /"
  fi
  case "$value/" in
    *"/../"* | *"/./"*)
      die 64 "$name contains traversal segments: $value"
      ;;
  esac
  printf '%s' "$value"
}

reject_overlapping_dirs() {
  local left_name="$1" left="$2" right_name="$3" right="$4"
  [ -n "$left_name" ] || die 1 "internal invariant: empty left directory name"
  [ -n "$right_name" ] || die 1 "internal invariant: empty right directory name"
  [[ "$left" == /* ]] || die 1 "internal invariant: left directory not absolute: $left"
  [[ "$right" == /* ]] || die 1 "internal invariant: right directory not absolute: $right"
  if [ "$left" = "$right" ] || [[ "$left" == "$right/"* ]] ||
    [[ "$right" == "$left/"* ]]; then
    die 64 "$left_name ($left) and $right_name ($right) must not overlap"
  fi
}

validate_positive_int() {
  local LC_ALL=C
  local name="$1" value="$2"
  [ -n "$name" ] || die 1 "internal invariant: empty integer variable name"
  if [[ "$value" =~ [[:space:][:cntrl:]] ]]; then
    die 64 "$name contains whitespace or control characters"
  fi
  if [[ ! "$value" =~ ^[1-9][0-9]*$ ]] || [ "${#value}" -gt 9 ]; then
    die 64 "$name must be a positive integer: $value"
  fi
}

validate_fuzz_commit() {
  local LC_ALL=C
  local target_name="$1" value="$2" max_crash_name_len
  [ -n "$target_name" ] || die 1 "internal invariant: empty target name"
  if [[ "$value" =~ [[:space:][:cntrl:]] ]]; then
    die 64 "GARIMPO_COMMIT_SHA contains whitespace or control characters"
  fi
  if [[ ! "$value" =~ ^[0-9a-fA-F]{7,40}$ ]]; then
    die 64 "GARIMPO_COMMIT_SHA must be 7-40 hex characters for fuzz runs: $value"
  fi
  max_crash_name_len=$((
    ${#target_name} + 1 + ${#value} + 1 + CRASH_KIND_BYTES_MAX + 1 + SHA256_HEX_LEN
  ))
  if [ "$max_crash_name_len" -gt "$SEGMENT_BYTES_MAX" ]; then
    die 64 "target and commit exceed maximum crash filename length ($SEGMENT_BYTES_MAX bytes)"
  fi
  printf '%s' "${value,,}"
}

is_cargo_mutants_cmd() {
  [ "$#" -ge 2 ] &&
    {
      [ "$1" = "cargo" ] || [[ "$1" == */cargo ]] ||
        [ "$1" = "cargo-mutants" ] || [[ "$1" == */cargo-mutants ]]
    } &&
    [ "$2" = "mutants" ]
}

reject_fuzzer_override() {
  local LC_ALL=C
  local arg
  for arg in "$@"; do
    case "$arg" in
      -artifact_prefix | -artifact_prefix=* | -exact_artifact_path | -exact_artifact_path=* \
        | -max_total_time | -max_total_time=*)
        if [[ "$arg" =~ [[:cntrl:]] ]]; then
          die 64 "do not pass managed libFuzzer artifact or budget flags"
        fi
        die 64 "do not pass $arg; garimpo-job-run manages budget and artifact_prefix"
        ;;
    esac
  done
}

reject_output_override() {
  local LC_ALL=C
  local arg
  for arg in "$@"; do
    if [ "$arg" = "--" ]; then
      return 0
    fi
    case "$arg" in
      -o | -o* | --output | --output=*)
        if [[ "$arg" =~ [[:cntrl:]] ]]; then
          die 64 "do not pass managed cargo-mutants output flags"
        fi
        die 64 "do not pass $arg; garimpo-job-run manages --output"
        ;;
    esac
    if [[ "$arg" =~ ^-[vVh]+o ]]; then
      if [[ "$arg" =~ [[:cntrl:]] ]]; then
        die 64 "do not pass managed cargo-mutants output flags"
      fi
      die 64 "do not pass $arg; garimpo-job-run manages --output"
    fi
  done
}

verify_no_symlink_ancestors() {
  local current="$1" rel="$2" segment
  local -a segments
  [[ "$current" == /* ]] || die 1 "internal invariant: symlink check base not absolute"
  [ -n "$rel" ] || die 1 "internal invariant: symlink check relative path empty"
  IFS='/' read -r -a segments <<< "$rel"
  for segment in "${segments[@]}"; do
    [ -n "$segment" ] || continue
    current="$current/$segment"
    if [ -L "$current" ]; then
      die 1 "refusing symlink directory component: $current"
    fi
  done
}

ensure_diff_dir() {
  local dir="$1" relative="$2" depth
  [ -d "$dir" ] && [ ! -L "$dir" ] || die 1 "invalid report directory: $dir"
  [[ "$relative" == diff/* ]] || die 1 "invalid diff path: $relative"
  for ((depth = 0; depth < MUTATION_DIFF_DEPTH_MAX; depth++)); do
    dir="$dir/${relative%%/*}"
    relative="${relative#*/}"
    if [ -L "$dir" ]; then
      die 1 "refusing symlink output directory: $dir"
    fi
    if [ ! -d "$dir" ]; then
      mkdir -- "$dir"
      if [ -n "$worker_uid" ]; then
        setfacl -P --set "u::rwx,u:$worker_uid:--x,g::---,o::---" -- "$dir"
      fi
    fi
    [[ "$relative" == */* ]] || return 0
  done
  die 1 "mutation diff path exceeds depth limit"
}

ATOMIC_COPY_SEQ=0
run_nonce=""
active_tmp_dst=""

atomic_copy() {
  local LC_ALL=C
  local src="$1" dst="$2" dst_dir tmp_dst
  [ -n "$src" ] || die 1 "internal invariant: atomic_copy empty source"
  [ -n "$dst" ] || die 1 "internal invariant: atomic_copy empty destination"
  [[ "$dst" == /* ]] || die 1 "internal invariant: atomic_copy destination not absolute"
  [[ "$run_nonce" =~ ^[0-9a-f]{32}$ ]] || die 1 "internal invariant: atomic_copy missing run nonce"
  if [ -L "$src" ] || [ ! -f "$src" ]; then
    die 1 "refusing to copy symlink or non-regular source: $src"
  fi
  if [ -L "$dst" ] || [ -d "$dst" ]; then
    die 1 "refusing to overwrite symlink or directory destination: $dst"
  fi
  dst_dir="${dst%/*}"
  [ -n "$dst_dir" ] || die 1 "internal invariant: atomic_copy destination has no parent directory: $dst"
  [ -d "$dst_dir" ] && [ ! -L "$dst_dir" ] || die 1 "invalid output directory: $dst_dir"
  case "$3" in
    worker | private) ;;
    *) die 1 "invalid output access: $3" ;;
  esac
  ATOMIC_COPY_SEQ=$((ATOMIC_COPY_SEQ + 1))
  tmp_dst="$dst_dir/.tmp.${run_nonce}.$$.$ATOMIC_COPY_SEQ"
  if [ -n "$worker_uid" ] || [ -e "$tmp_dst" ] || [ -L "$tmp_dst" ]; then
    tmp_dst="$(mktemp "$dst_dir/.tmp.XXXXXX")"
  fi
  active_tmp_dst="$tmp_dst"
  if ! cp --no-dereference -- "$src" "$tmp_dst"; then
    rm --force -- "$tmp_dst"
    active_tmp_dst=""
    return 1
  fi
  if [ -L "$tmp_dst" ] || [ ! -f "$tmp_dst" ]; then
    rm --force -- "$tmp_dst"
    active_tmp_dst=""
    die 1 "refusing symlink or non-regular file after copy: $src"
  fi
  if [ -n "$worker_uid" ] && [ "$3" = worker ]; then
    if ! setfacl -P --set "u::rw-,u:$worker_uid:r--,g::---,o::---" -- "$tmp_dst"; then
      die 1 "cannot grant worker read access to $dst"
    fi
  fi
  if ! mv --force --no-target-directory -- "$tmp_dst" "$dst"; then
    rm --force -- "$tmp_dst"
    active_tmp_dst=""
    return 1
  fi
  active_tmp_dst=""
  if [ -L "$dst" ] || [ ! -f "$dst" ]; then
    die 1 "internal invariant: atomic_copy destination invalid after rename: $dst"
  fi
}

classify_log_tail() {
  local LC_ALL=C
  local log_file="$1"
  [ -n "$log_file" ] || die 1 "internal invariant: classify_log_tail empty log_file"
  if [ -s "$log_file" ]; then
    if grep --text --quiet --fixed-strings 'panicked at ' -- "$log_file"; then
      printf 'panic'
      return 0
    fi
    if grep --text --quiet --fixed-strings 'ERROR: AddressSanitizer:' -- "$log_file" ||
      grep --text --quiet --fixed-strings 'SUMMARY: AddressSanitizer:' -- "$log_file" ||
      grep --text --quiet --fixed-strings 'runtime error:' -- "$log_file"; then
      printf 'asan'
      return 0
    fi
    if grep --text --quiet --fixed-strings \
      'ERROR: libFuzzer: out-of-memory' -- "$log_file" ||
      grep --text --quiet --fixed-strings \
        'SUMMARY: libFuzzer: out-of-memory' -- "$log_file"; then
      printf 'oom'
      return 0
    fi
    if grep --text --quiet --fixed-strings 'ERROR: libFuzzer: timeout' -- "$log_file" ||
      grep --text --quiet --fixed-strings 'SUMMARY: libFuzzer: timeout' -- "$log_file" ||
      grep --text --quiet --extended-regexp \
        '^[[:space:]]*ALARM: working on the last Unit' -- "$log_file"; then
      printf 'timeout'
      return 0
    fi
    if grep --text --quiet --fixed-strings 'ERROR: LeakSanitizer:' -- "$log_file" ||
      grep --text --quiet --fixed-strings 'SUMMARY: LeakSanitizer:' -- "$log_file"; then
      printf 'leak'
      return 0
    fi
  fi
  printf 'crash'
}

harvest_crashes() {
  local LC_ALL=C
  local crash_dir="$1" dest_dir="$2" log_file="$3"
  local entry artifact base sha kind log_fallback dest_name dest_path
  local list_file hashes_file entry_count=0 count=0
  local -a pipe_rc
  [ -d "$crash_dir" ] && [ ! -L "$crash_dir" ] ||
    die 1 "internal invariant: invalid crash_dir: $crash_dir"
  [ -d "$dest_dir" ] && [ ! -L "$dest_dir" ] ||
    die 1 "internal invariant: invalid crash dest_dir: $dest_dir"
  list_file="$(mktemp "$run_tmp/crashes-list.XXXXXX")"
  hashes_file="$(mktemp "$run_tmp/crashes-hashes.XXXXXX")"
  set +o errexit
  find -P "$crash_dir" -maxdepth 1 -type f ! -name '.*' -print0 |
    head --zero-terminated --lines="$((CRASH_ARTIFACTS_MAX + 1))" |
    LC_ALL=C sort --zero-terminated > "$list_file"
  pipe_rc=("${PIPESTATUS[@]}")
  set -o errexit
  if [ "${pipe_rc[1]}" -ne 0 ] || [ "${pipe_rc[2]}" -ne 0 ]; then
    die 1 "failed to enumerate crash artifacts"
  fi
  entry_count="$(tr --complement --delete '\000' < "$list_file" | wc --bytes)"
  entry_count="${entry_count//[[:space:]]/}"
  [[ "$entry_count" =~ ^[0-9]+$ ]] ||
    die 1 "internal invariant: invalid crash artifact count: $entry_count"
  if [ "$entry_count" -gt "$CRASH_ARTIFACTS_MAX" ]; then
    die 1 "crash artifact count exceeds limit ($CRASH_ARTIFACTS_MAX)"
  fi
  if [ "${pipe_rc[0]}" -ne 0 ]; then
    die 1 "failed to enumerate crash artifacts (find exit ${pipe_rc[0]})"
  fi
  if [ "$entry_count" -gt 0 ]; then
    log_fallback="$(classify_log_tail "$log_file")"
    xargs --null --no-run-if-empty sha256sum --text --zero -- < "$list_file" > "$hashes_file"
    while IFS= read -r -d "" entry; do
      count=$((count + 1))
      if [ "$count" -gt "$CRASH_ARTIFACTS_MAX" ]; then
        die 1 "crash artifact count exceeds limit ($CRASH_ARTIFACTS_MAX)"
      fi
      sha="${entry%%  *}"
      artifact="${entry#*  }"
      if [[ ! "$sha" =~ ^[0-9a-f]{64}$ ]]; then
        die 1 "internal invariant: invalid sha256 digest: $sha"
      fi
      if [ -L "$artifact" ] || [ ! -f "$artifact" ]; then
        die 1 "refusing to hash symlink or non-regular file: $artifact"
      fi
      base="${artifact##*/}"
      case "$base" in
        oom-*) kind="oom" ;;
        timeout-*) kind="timeout" ;;
        leak-*) kind="leak" ;;
        slow-unit-* | slow_unit-*) kind="slow_unit" ;;
        *) kind="$log_fallback" ;;
      esac
      dest_name="${target}-${commit}-${kind}-${sha}"
      if [ "${#dest_name}" -gt "$SEGMENT_BYTES_MAX" ]; then
        die 1 "crash filename exceeds $SEGMENT_BYTES_MAX bytes: $dest_name"
      fi
      dest_path="$dest_dir/$dest_name"
      if [ -L "$dest_path" ] || { [ -e "$dest_path" ] && [ ! -f "$dest_path" ]; }; then
        die 1 "destination path is not a regular file: $dest_path"
      fi
      if [ ! -f "$dest_path" ]; then
        atomic_copy "$artifact" "$dest_path" worker
      fi
    done < "$hashes_file"
    if [ "$count" -ne "$entry_count" ]; then
      die 1 "internal invariant: crash hash count ($count) != listed ($entry_count)"
    fi
  fi
  rm --force -- "$list_file" "$hashes_file"
}

merge_corpus() {
  local LC_ALL=C
  local work_dir="$1" dest_dir="$2"
  local entry input sha dest_path list_file hashes_file entry_count=0 count=0
  local -a pipe_rc
  [ -d "$work_dir" ] && [ ! -L "$work_dir" ] ||
    die 1 "internal invariant: invalid work_dir: $work_dir"
  [ -d "$dest_dir" ] && [ ! -L "$dest_dir" ] ||
    die 1 "internal invariant: invalid corpus dest_dir: $dest_dir"
  list_file="$(mktemp "$run_tmp/corpus-list.XXXXXX")"
  hashes_file="$(mktemp "$run_tmp/corpus-hashes.XXXXXX")"
  set +o errexit
  find -P "$work_dir" -mindepth 1 -maxdepth 4 \( -name '.*' -prune \) \
    -o \( -type f -print0 \) |
    head --zero-terminated --lines="$((CORPUS_FILES_MAX + 1))" |
    LC_ALL=C sort --zero-terminated > "$list_file"
  pipe_rc=("${PIPESTATUS[@]}")
  set -o errexit
  if [ "${pipe_rc[1]}" -ne 0 ] || [ "${pipe_rc[2]}" -ne 0 ]; then
    die 1 "failed to enumerate discovered corpus files"
  fi
  entry_count="$(tr --complement --delete '\000' < "$list_file" | wc --bytes)"
  entry_count="${entry_count//[[:space:]]/}"
  [[ "$entry_count" =~ ^[0-9]+$ ]] ||
    die 1 "internal invariant: invalid corpus file count: $entry_count"
  if [ "$entry_count" -gt "$CORPUS_FILES_MAX" ]; then
    die 1 "discovered corpus file count exceeds limit ($CORPUS_FILES_MAX)"
  fi
  if [ "${pipe_rc[0]}" -ne 0 ]; then
    die 1 "failed to enumerate discovered corpus files (find exit ${pipe_rc[0]})"
  fi
  if [ "$entry_count" -gt 0 ]; then
    xargs --null --no-run-if-empty sha256sum --text --zero -- < "$list_file" > "$hashes_file"
    while IFS= read -r -d "" entry; do
      count=$((count + 1))
      if [ "$count" -gt "$CORPUS_FILES_MAX" ]; then
        die 1 "discovered corpus file count exceeds limit ($CORPUS_FILES_MAX)"
      fi
      sha="${entry%%  *}"
      input="${entry#*  }"
      if [[ ! "$sha" =~ ^[0-9a-f]{64}$ ]]; then
        die 1 "internal invariant: invalid sha256 digest: $sha"
      fi
      if [ -L "$input" ] || [ ! -f "$input" ]; then
        die 1 "refusing to hash symlink or non-regular file: $input"
      fi
      dest_path="$dest_dir/$sha"
      if [ -L "$dest_path" ] || { [ -e "$dest_path" ] && [ ! -f "$dest_path" ]; }; then
        die 1 "destination path is not a regular file: $dest_path"
      fi
      if [ ! -f "$dest_path" ]; then
        atomic_copy "$input" "$dest_path" private
      fi
    done < "$hashes_file"
    if [ "$count" -ne "$entry_count" ]; then
      die 1 "internal invariant: corpus hash count ($count) != listed ($entry_count)"
    fi
  fi
  rm --force -- "$list_file" "$hashes_file"
}

copy_mutation_outputs() {
  local LC_ALL=C
  local out_root="$1" report_dir="$2"
  local src_dir="" diff_file rel_path list_file entry_count=0 count=0 total_count=0
  local -a pipe_rc
  [ -d "$out_root" ] && [ ! -L "$out_root" ] ||
    die 1 "internal invariant: invalid mutants out_root: $out_root"
  [ -d "$report_dir" ] && [ ! -L "$report_dir" ] ||
    die 1 "internal invariant: invalid report_dir: $report_dir"
  if [ -L "$out_root/mutants.out" ] ||
    { [ -e "$out_root/mutants.out" ] && [ ! -d "$out_root/mutants.out" ]; }; then
    die 1 "refusing symlink or non-directory mutation output directory: $out_root/mutants.out"
  fi
  if [ -d "$out_root/mutants.out" ] &&
    { [ -e "$out_root/mutants.out/outcomes.json" ] || [ -L "$out_root/mutants.out/outcomes.json" ]; }; then
    src_dir="$out_root/mutants.out"
  elif [ -e "$out_root/outcomes.json" ] || [ -L "$out_root/outcomes.json" ]; then
    src_dir="$out_root"
  elif [ -d "$out_root/mutants.out" ]; then
    src_dir="$out_root/mutants.out"
  else
    src_dir="$out_root"
  fi

  if [ -L "$src_dir/mutants.json" ] ||
    { [ -e "$src_dir/mutants.json" ] && [ ! -f "$src_dir/mutants.json" ]; }; then
    die 1 "refusing symlink or non-regular mutation inventory: $src_dir/mutants.json"
  fi
  if [ -f "$src_dir/mutants.json" ]; then
    atomic_copy "$src_dir/mutants.json" "$report_dir/mutants.json" worker
  fi
  if [ -L "$src_dir/diff" ] ||
    { [ -e "$src_dir/diff" ] && [ ! -d "$src_dir/diff" ]; }; then
    die 1 "refusing symlink or non-directory mutation diff directory: $src_dir/diff"
  fi
  if [ -d "$src_dir/diff" ]; then
    list_file="$(mktemp "$run_tmp/diff-list.XXXXXX")"
    set +o errexit
    find -P "$src_dir/diff" -mindepth 1 -maxdepth "$MUTATION_DIFF_DEPTH_MAX" \
      \( -name '.*' -prune \) \
      -o \( -type f -print0 \) |
      head --zero-terminated --lines="$((MUTATION_DIFFS_MAX + 1))" |
      LC_ALL=C sort --zero-terminated > "$list_file"
    pipe_rc=("${PIPESTATUS[@]}")
    set -o errexit
    if [ "${pipe_rc[1]}" -ne 0 ] || [ "${pipe_rc[2]}" -ne 0 ]; then
      die 1 "failed to enumerate mutation diff files"
    fi
    entry_count="$(tr --complement --delete '\000' < "$list_file" | wc --bytes)"
    entry_count="${entry_count//[[:space:]]/}"
    [[ "$entry_count" =~ ^[0-9]+$ ]] ||
      die 1 "internal invariant: invalid mutation diff count: $entry_count"
    if [ "$entry_count" -gt "$MUTATION_DIFFS_MAX" ]; then
      die 1 "mutation diff count exceeds limit ($MUTATION_DIFFS_MAX)"
    fi
    if [ "${pipe_rc[0]}" -ne 0 ]; then
      die 1 "failed to enumerate mutation diff files (find exit ${pipe_rc[0]})"
    fi
    count=0
    while IFS= read -r -d "" diff_file; do
      count=$((count + 1))
      total_count=$((total_count + 1))
      if [ "$total_count" -gt "$MUTATION_DIFFS_MAX" ]; then
        die 1 "mutation diff count exceeds limit ($MUTATION_DIFFS_MAX)"
      fi
      rel_path="${diff_file#"$src_dir"/}"
      if [ -z "$rel_path" ] || [ "$rel_path" = "$diff_file" ] ||
        [[ "$rel_path" == /* ]] || [[ "$rel_path" == *".."* ]]; then
        die 1 "internal invariant: unsafe diff relative path: $rel_path"
      fi
      ensure_diff_dir "$report_dir" "$rel_path"
      atomic_copy "$diff_file" "$report_dir/$rel_path" worker
    done < "$list_file"
    if [ "$count" -ne "$entry_count" ]; then
      die 1 "internal invariant: diff copy count ($count) != listed ($entry_count)"
    fi
    rm --force -- "$list_file"
  fi

  list_file="$(mktemp "$run_tmp/top-diff-list.XXXXXX")"
  set +o errexit
  find -P "$src_dir" -maxdepth 1 -type f ! -name '.*' -name '*.diff' -print0 |
    head --zero-terminated --lines="$((MUTATION_DIFFS_MAX + 1))" |
    LC_ALL=C sort --zero-terminated > "$list_file"
  pipe_rc=("${PIPESTATUS[@]}")
  set -o errexit
  if [ "${pipe_rc[1]}" -ne 0 ] || [ "${pipe_rc[2]}" -ne 0 ]; then
    die 1 "failed to enumerate top-level mutation diff files"
  fi
  entry_count="$(tr --complement --delete '\000' < "$list_file" | wc --bytes)"
  entry_count="${entry_count//[[:space:]]/}"
  [[ "$entry_count" =~ ^[0-9]+$ ]] ||
    die 1 "internal invariant: invalid top-level diff count: $entry_count"
  if [ "$((total_count + entry_count))" -gt "$MUTATION_DIFFS_MAX" ]; then
    die 1 "mutation diff count exceeds limit ($MUTATION_DIFFS_MAX)"
  fi
  if [ "${pipe_rc[0]}" -ne 0 ]; then
    die 1 "failed to enumerate top-level mutation diff files (find exit ${pipe_rc[0]})"
  fi
  count=0
  while IFS= read -r -d "" diff_file; do
    count=$((count + 1))
    total_count=$((total_count + 1))
    if [ "$total_count" -gt "$MUTATION_DIFFS_MAX" ]; then
      die 1 "mutation diff count exceeds limit ($MUTATION_DIFFS_MAX)"
    fi
    rel_path="${diff_file#"$src_dir"/}"
    if [ -z "$rel_path" ] || [ "$rel_path" = "$diff_file" ] ||
      [[ "$rel_path" == /* ]] || [[ "$rel_path" == *".."* ]]; then
      die 1 "internal invariant: unsafe top-level diff path: $rel_path"
    fi
    atomic_copy "$diff_file" "$report_dir/$rel_path" worker
  done < "$list_file"
  if [ "$count" -ne "$entry_count" ]; then
    die 1 "internal invariant: top-level diff copy count ($count) != listed ($entry_count)"
  fi
  rm --force -- "$list_file"

  if [ -L "$src_dir/missed.txt" ] ||
    { [ -e "$src_dir/missed.txt" ] && [ ! -f "$src_dir/missed.txt" ]; }; then
    die 1 "refusing symlink or non-regular mutation output: $src_dir/missed.txt"
  fi
  if [ -f "$src_dir/missed.txt" ]; then
    atomic_copy "$src_dir/missed.txt" "$report_dir/missed.txt" private
  fi
  if [ -L "$src_dir/outcomes.json" ] ||
    { [ -e "$src_dir/outcomes.json" ] && [ ! -f "$src_dir/outcomes.json" ]; }; then
    die 1 "refusing symlink or non-regular mutation output: $src_dir/outcomes.json"
  fi
  if [ -f "$src_dir/outcomes.json" ]; then
    atomic_copy "$src_dir/outcomes.json" "$report_dir/outcomes.json" worker
  fi
}

if [ "$#" -gt 0 ] && [ "$1" = "--" ]; then
  shift
fi
if [ "$#" -eq 0 ]; then
  die 64 "missing target command"
fi
if [ -z "$1" ]; then
  die 64 "target command must not be empty"
fi
if [[ "$1" =~ [[:cntrl:]] ]]; then
  die 64 "target command contains control characters"
fi
if [[ "$1" == -* ]]; then
  die 64 "target command must not start with '-': $1"
fi

run_id="${GARIMPO_RUN_ID:-}"
project="${GARIMPO_PROJECT:-}"
target="${GARIMPO_TARGET:-}"
kind="${GARIMPO_KIND:-}"
commit_raw="${GARIMPO_COMMIT_SHA:-${GARIMPO_COMMIT_REF:-}}"
budget="${GARIMPO_TIME_BUDGET_SECONDS:-}"
seed_corpus_raw="${GARIMPO_SEED_CORPUS_DIR:-}"

worker_uid="${GARIMPO_WORKER_UID:-}"
if [ -n "$worker_uid" ]; then
  if [[ ! "$worker_uid" =~ ^[1-9][0-9]{0,9}$ ]] || ((worker_uid >= 4294967295)); then
    die 64 "invalid GARIMPO_WORKER_UID"
  fi
  if [ "$worker_uid" = "$EUID" ]; then
    worker_uid=""
  fi
fi

validate_segment "GARIMPO_RUN_ID" "$run_id"
validate_segment "GARIMPO_PROJECT" "$project"
validate_segment "GARIMPO_TARGET" "$target"
if [[ "$target" == *- ]]; then
  die 64 "GARIMPO_TARGET must not end with '-': $target"
fi
validate_segment "GARIMPO_COMMIT_SHA" "$commit_raw"

data_dir="$(normalize_abs_dir "GARIMPO_DATA_DIR" "${GARIMPO_DATA_DIR-/data}")"
if [ -L "$data_dir" ]; then
  die 64 "GARIMPO_DATA_DIR must not be a symlink: $data_dir"
fi
if [ -e "$data_dir" ] && [ ! -d "$data_dir" ]; then
  die 64 "GARIMPO_DATA_DIR must be a directory: $data_dir"
fi
tmp_root="$(normalize_abs_dir "TMPDIR" "${TMPDIR-/tmp}")"
reject_overlapping_dirs "GARIMPO_DATA_DIR" "$data_dir" "TMPDIR" "$tmp_root"
seed_corpus=""
if [ -n "$seed_corpus_raw" ]; then
  seed_corpus="$(normalize_abs_dir "GARIMPO_SEED_CORPUS_DIR" "$seed_corpus_raw")"
  if [ -L "$seed_corpus" ]; then
    die 64 "GARIMPO_SEED_CORPUS_DIR must not be a symlink: $seed_corpus"
  fi
  if [ -e "$seed_corpus" ] && [ ! -d "$seed_corpus" ]; then
    die 64 "GARIMPO_SEED_CORPUS_DIR must be a directory: $seed_corpus"
  fi
  if [ "$seed_corpus" = "$tmp_root" ] || [[ "$tmp_root" == "$seed_corpus/"* ]]; then
    die 64 "GARIMPO_SEED_CORPUS_DIR ($seed_corpus) must not contain TMPDIR ($tmp_root)"
  fi
fi

commit=""
case "$kind" in
  fuzz)
    if [ -z "$budget" ]; then
      die 64 "GARIMPO_TIME_BUDGET_SECONDS is required for fuzz runs"
    fi
    validate_positive_int "GARIMPO_TIME_BUDGET_SECONDS" "$budget"
    commit="$(validate_fuzz_commit "$target" "$commit_raw")"
    reject_fuzzer_override "${@:2}"
    ;;
  mutation)
    if [ -n "$budget" ]; then
      validate_positive_int "GARIMPO_TIME_BUDGET_SECONDS" "$budget"
    fi
    if is_cargo_mutants_cmd "$@"; then
      reject_output_override "${@:3}"
    else
      reject_output_override "${@:2}"
    fi
    ;;
  *)
    if [[ "$kind" =~ [[:cntrl:]] ]]; then
      die 64 "GARIMPO_KIND must be 'fuzz' or 'mutation'"
    fi
    die 64 "GARIMPO_KIND must be 'fuzz' or 'mutation' (got '$kind')"
    ;;
esac

child_pid=""
tee_pid=""
diag_pid=""
termination_signal=""
signal_count=0
signal_forwarded=0
child_exit=0
cleanup_paths=()

cleanup() {
  if [ -n "$child_pid" ]; then
    kill -TERM "$child_pid" 2>/dev/null || true
  fi
  if [ -n "$tee_pid" ]; then
    kill -KILL "$tee_pid" 2>/dev/null || true
    wait "$tee_pid" 2>/dev/null || true
    tee_pid=""
  fi
  if [ -n "$diag_pid" ]; then
    kill -KILL "$diag_pid" 2>/dev/null || true
    wait "$diag_pid" 2>/dev/null || true
    diag_pid=""
  fi
  if [ -n "$active_tmp_dst" ]; then
    rm --force -- "$active_tmp_dst" || true
    active_tmp_dst=""
  fi
  if [ "${#cleanup_paths[@]}" -gt 0 ]; then
    rm --recursive --force -- "${cleanup_paths[@]}" || true
  fi
}

forward_signal() {
  local sig="$1"
  termination_signal="$sig"
  signal_count=$((signal_count + 1))
  if [ -n "$child_pid" ]; then
    signal_forwarded=1
    kill "-$sig" "$child_pid" 2>/dev/null || true
  fi
}

wait_for_child() {
  local LC_ALL=C
  local pid="$1" status=0 before_count attempt=0
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || die 1 "internal invariant: invalid child pid: $pid"
  while [ "$attempt" -lt "$WAIT_INTERRUPTS_MAX" ]; do
    attempt=$((attempt + 1))
    before_count="$signal_count"
    set +o errexit
    wait "$pid"
    status=$?
    set -o errexit
    if [ "$signal_count" -eq "$before_count" ] || ! kill -0 "$pid" 2>/dev/null; then
      child_exit="$status"
      return 0
    fi
  done
  die 1 "exceeded maximum signal interrupts ($WAIT_INTERRUPTS_MAX) waiting for child $pid"
}

wait_for_helper() {
  local LC_ALL=C
  local pid="$1" poll=0
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || die 1 "internal invariant: invalid helper pid: $pid"
  while [ "$poll" -lt "$HELPER_WAIT_POLLS_MAX" ]; do
    if ! kill -0 "$pid" 2>/dev/null; then
      set +o errexit
      wait "$pid" 2>/dev/null
      set -o errexit
      return 0
    fi
    poll=$((poll + 1))
    sleep 0.1
  done
  kill -KILL "$pid" 2>/dev/null || true
  set +o errexit
  wait "$pid" 2>/dev/null
  set -o errexit
}

trap cleanup EXIT
trap 'forward_signal TERM' TERM
trap 'forward_signal INT' INT

run_nonce="$(od --address-radix=none --format=x1 --read-bytes="$RUN_NONCE_BYTES" /dev/urandom |
  tr --delete ' \t\n')"
[[ "$run_nonce" =~ ^[0-9a-f]{32}$ ]] || die 1 "internal invariant: invalid run nonce"

if [ "$kind" = "fuzz" ]; then
  binary="$1"
  shift
  corpus_dir="$data_dir/projects/$project/corpus/$target"
  crashes_dir="$data_dir/projects/$project/crashes/$run_id"
  verify_no_symlink_ancestors "$data_dir" "projects/$project/corpus/$target"
  verify_no_symlink_ancestors "$data_dir" "projects/$project/crashes/$run_id"
  mkdir --parents -- "$corpus_dir" "$crashes_dir"

  run_tmp="$(mktemp --directory "$tmp_root/garimpo-run.XXXXXX")"
  cleanup_paths=("$run_tmp")
  work_corpus="$run_tmp/corpus"
  crash_tmp="$run_tmp/crashes"
  mkdir --parents -- "$work_corpus" "$crash_tmp"

  log_fifo="$run_tmp/fuzzer.fifo"
  diag_fifo="$run_tmp/diag.fifo"
  log_file="$run_tmp/fuzzer.log"
  mkfifo "$log_fifo" "$diag_fifo"

  fuzzer_args=("$work_corpus" "$corpus_dir")
  if [ -n "$seed_corpus" ] && [ -d "$seed_corpus" ] && [ "$seed_corpus" != "$corpus_dir" ]; then
    fuzzer_args+=("$seed_corpus")
  fi
  fuzzer_args+=(
    "-max_total_time=$budget"
    "-artifact_prefix=$crash_tmp/"
    "$@"
  )

  if [ -n "$termination_signal" ]; then
    if [ "$termination_signal" = "INT" ]; then
      exit 130
    fi
    exit 143
  fi

  (
    trap "" TERM INT
    exec tail --bytes="$LOG_TAIL_BYTES_MAX" < "$diag_fifo" > "$log_file"
  ) &
  diag_pid=$!

  (
    trap "" TERM INT
    exec tee -- "$diag_fifo" < "$log_fifo"
  ) &
  tee_pid=$!

  if [ -n "$termination_signal" ]; then
    if [ "$termination_signal" = "INT" ]; then
      exit 130
    fi
    exit 143
  fi

  env --default-signal=INT -- "${BASH:-bash}" -c 'exec -- "$@"' _ \
    "$binary" "${fuzzer_args[@]}" > "$log_fifo" 2>&1 &
  child_pid=$!
  if [ -n "$termination_signal" ] && [ "$signal_forwarded" -eq 0 ]; then
    signal_forwarded=1
    kill "-$termination_signal" "$child_pid" 2>/dev/null || true
  fi

  wait_for_child "$child_pid"
  child_pid=""

  wait_for_helper "$tee_pid"
  tee_pid=""
  wait_for_helper "$diag_pid"
  diag_pid=""

  harvest_crashes "$crash_tmp" "$crashes_dir" "$log_file"
  merge_corpus "$work_corpus" "$corpus_dir"

  exit "$child_exit"
fi

[ "$kind" = "mutation" ] || die 1 "internal invariant: unexpected GARIMPO_KIND: $kind"

report_dir="$data_dir/projects/$project/reports/$run_id"
verify_no_symlink_ancestors "$data_dir" "projects/$project/reports/$run_id"
mkdir --parents -- "$report_dir"

run_tmp="$(mktemp --directory "$tmp_root/garimpo-run.XXXXXX")"
cleanup_paths=("$run_tmp")
mutants_out="$run_tmp/mutants-out"
mkdir --parents -- "$mutants_out"

if is_cargo_mutants_cmd "$@"; then
  cargo_bin="$1"
  shift 2
  mutation_cmd=("$cargo_bin" mutants --output "$mutants_out" "$@")
else
  mutation_bin="$1"
  shift
  mutation_cmd=("$mutation_bin" --output "$mutants_out" "$@")
fi

if [ -n "$termination_signal" ]; then
  if [ "$termination_signal" = "INT" ]; then
    exit 130
  fi
  exit 143
fi

env --default-signal=INT -- "${BASH:-bash}" -c 'exec -- "$@"' _ \
  "${mutation_cmd[@]}" &
child_pid=$!
if [ -n "$termination_signal" ] && [ "$signal_forwarded" -eq 0 ]; then
  signal_forwarded=1
  kill "-$termination_signal" "$child_pid" 2>/dev/null || true
fi

wait_for_child "$child_pid"
child_pid=""

copy_mutation_outputs "$mutants_out" "$report_dir"
if [ "$termination_signal" = "INT" ]; then
  exit 130
fi
if [ -n "$termination_signal" ]; then
  exit 143
fi

exit "$child_exit"
