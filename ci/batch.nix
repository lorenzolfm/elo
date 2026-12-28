{
  mockFuzz,
  mockMutants,
  pkgs,
  revision,
  revisionOfChecks,
}: imageOf: let
  inherit (pkgs) lib;
  image = imageOf revision;
  name = image.imageName;

  smokeTest = pkgs.writeShellApplication {
    name = "smoke-batch-image";
    runtimeInputs = [pkgs.coreutils pkgs.findutils pkgs.gnutar pkgs.gzip pkgs.jq pkgs.proot];
    text = lib.readFile ./smoke-batch-image.sh;
  };

  checkReaders = pkgs.writeShellApplication {
    name = "check-batch-readers";
    runtimeInputs = [pkgs.acl pkgs.util-linux];
    text = ''
      docker load --input ${imageOf revisionOfChecks}
      project=/data/projects/elo
      mkdir --parents "$project"/{corpus/frame,crashes/fuzz,reports/mutation}
      chown --recursive 1001:1001 /data
      setfacl --recursive -m u:65532:rwx,d:u:1001:rwx,d:g::---,d:o::--- /data

      run_job() {
        local kind="$1" mode="$2" mock="$3" expected="$4" status=0
        docker run --rm --tmpfs /tmp --volume /data:/data --volume "$mock:/mock:ro" \
          --env GARIMPO_PROJECT=elo --env GARIMPO_TARGET=frame --env GARIMPO_COMMIT_SHA=deadbeef \
          --env GARIMPO_WORKER_UID=1001 --env GARIMPO_TIME_BUDGET_SECONDS=5 \
          --env GARIMPO_KIND="$kind" --env GARIMPO_RUN_ID="$kind" --env MOCK_MODE="$mode" \
          elo-fuzz:local /mock || status=$?
        test "$status" -eq "$expected"
      }

      check_readable() {
        test "$(stat --format=%u "$1")" = 65532
        getfacl --absolute-names --numeric "$1" | grep -Fx "user:1001:r--"
        setpriv --reuid=1001 --regid=1001 --clear-groups cat "$1"
      }

      run_job fuzz crash ${mockFuzz} 77
      check_readable "$project"/crashes/fuzz/frame-deadbeef-panic-*
      test "$(stat --format=%a "$project"/corpus/frame/*)" = 600

      run_job mutation nested ${mockMutants} 2
      report="$project/reports/mutation"
      for dir in diff diff/a diff/a/b diff/a/b/c; do
        getfacl --absolute-names --numeric "$report/$dir" | grep -Fx "user:1001:--x"
      done
      for file in mutants.json outcomes.json diff/0001.diff diff/a/b/c/deep.diff; do
        check_readable "$report/$file"
      done
      test "$(stat --format=%a "$report/missed.txt")" = 600
    '';
  };

  readers = pkgs.testers.runNixOSTest {
    name = "elo-batch-readers";
    requiredFeatures.kvm = false;
    nodes.machine = {
      virtualisation.docker.enable = true;
      virtualisation.diskSize = 8192;
    };
    testScript = ''
      machine.wait_for_unit("docker.service")
      machine.succeed("bash -x ${lib.getExe checkReaders}")
    '';
  };

  smokeOf = revision:
    pkgs.runCommand "${name}-image-smoke" {} ''
      ${lib.getExe smokeTest} ${name} ${imageOf revision} ${revision}
      touch "$out"
    '';
in
  image
  // {
    check =
      if name == "elo-fuzz" && pkgs.stdenv.hostPlatform.isx86_64
      then
        pkgs.linkFarm "elo-fuzz-image-check" {
          inherit readers;
          smoke = smokeOf revisionOfChecks;
        }
      else smokeOf revisionOfChecks;
  }
  // lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
    publish = pkgs.writeShellApplication {
      name = "publish-${name}-image";
      runtimeInputs = [pkgs.coreutils pkgs.git pkgs.jq pkgs.skopeo];
      runtimeEnv = {
        BATCH_IMAGE = image;
        BATCH_IMAGE_NAME = name;
      };
      derivationArgs.smoke = smokeOf revision;
      text = lib.readFile ./push-image.sh;
    };
  }
