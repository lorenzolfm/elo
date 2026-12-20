{
  checks,
  coreutils,
  gh,
  git,
  gnugrep,
  jq,
  lib,
  packages,
  python3,
  skopeo,
  stdenv,
  writeShellApplication,
}: let
  ci = lib.importTOML ../ci.toml;
  step = lib.findSingle (step: step.name == "deploy") (throw "ci.toml has no deploy step") (throw "ci.toml has two deploy steps") ci.steps;
  checkNames = lib.attrNames checks;
  packageNames = lib.subtractLists checkNames (lib.attrNames packages ++ ["deploy"]);
  required = checkNames ++ map (name: "packages.${stdenv.hostPlatform.system}.${name}") packageNames;
  missing = lib.subtractLists step.needs required;
  unknown = lib.subtractLists required step.needs;
in
  lib.throwIf (missing != []) "the deploy step in ci.toml would not wait for: ${lib.concatStringsSep ", " missing}"
  lib.throwIf (unknown != []) "the deploy step in ci.toml needs jobs that do not exist: ${lib.concatStringsSep ", " unknown}"
  (writeShellApplication {
    name = "deploy";
    runtimeInputs = [coreutils gh git gnugrep jq python3 skopeo];
    runtimeEnv.ELO_IMAGE = packages.elo-image;
    text = lib.readFile ./deploy.sh;
  })
