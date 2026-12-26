{
  checks,
  coreutils,
  gh,
  git,
  gnugrep,
  image,
  jq,
  lib,
  openssh,
  python3,
  skopeo,
  writeShellApplication,
}: let
  ci = lib.importTOML ../ci.toml;
  step = lib.findSingle (step: step.name == "deploy") (throw "ci.toml has no deploy step") (throw "ci.toml has two deploy steps") ci.steps;
  required = lib.attrNames checks;
  missing = lib.subtractLists step.needs required;
  unknown = lib.subtractLists required step.needs;
in
  lib.throwIf (missing != []) "the deploy step in ci.toml would not wait for: ${lib.concatStringsSep ", " missing}"
  lib.throwIf (unknown != []) "the deploy step in ci.toml needs jobs that do not exist: ${lib.concatStringsSep ", " unknown}"
  (writeShellApplication {
    name = "deploy";
    runtimeInputs = [coreutils gh git gnugrep jq openssh python3 skopeo];
    runtimeEnv.ELO_IMAGE = image;
    text = lib.readFile ./deploy.sh;
  })
