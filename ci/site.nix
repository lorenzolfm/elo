{
  dockerTools,
  lib,
  runCommand,
  testers,
  writeShellScript,
}: let
  dockerfile = builtins.readFile ../site/Dockerfile;
  from = lib.findFirst (lib.hasPrefix "FROM ") (throw "site/Dockerfile needs a FROM instruction") (lib.splitString "\n" dockerfile);
  pin = builtins.match "FROM ([^ :@]+):[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}@(sha256:[0-9a-f]{64})" from;
  imageName = builtins.head pin;
  imageDigest = builtins.elemAt pin 1;
  sourceHash = builtins.hashString "sha256" "${imageName}@${imageDigest}";
  buildSite = arch: hash: let
    finalImageName = "localhost/elo-site-base";
    base = dockerTools.pullImage {
      inherit arch hash imageName imageDigest finalImageName;
      finalImageTag = arch;
      name = "elo-site-base-${sourceHash}-${arch}.tar";
    };
    context = runCommand "elo-site-context-${arch}" {} ''
      cp -r ${../site} "$out"
      substituteInPlace "$out/Dockerfile" --replace-fail \
        ${lib.escapeShellArg from} 'FROM ${finalImageName}:${arch}'
    '';
  in ''
    docker load --input ${base}
    docker build --network=none --platform linux/${arch} --tag elo-site:${arch} ${context}
    test "$(docker image inspect --format '{{.Architecture}}' elo-site:${arch})" = ${arch}
  '';
  check = writeShellScript "check-site" ''
    set -euo pipefail
    ${buildSite "arm64" "sha256-aE/hlDcqTNqk0RTmVqE3qL0QRMh7Z9RND+GuMTkc0Qo="}
    ${buildSite "amd64" "sha256-P7egn/+g6RmMpKdZoYrpWeAxhonuEjTr4b4LoEGpcqw="}
    docker tag elo-site:amd64 elo-site:local
    bash -x ${./smoke-site.sh} ${../site}
  '';
in
  assert lib.assertMsg (pin != null) "Pin the site Dockerfile base image by tag and sha256 digest";
    testers.runNixOSTest {
      name = "elo-site";
      requiredFeatures.kvm = false;
      nodes.machine.virtualisation.docker.enable = true;
      testScript = ''
        machine.start()
        machine.wait_for_unit("docker.service")
        machine.succeed("${check}")
      '';
    }
