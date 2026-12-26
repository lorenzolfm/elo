{
  pkgs,
  revision,
  revisionOfChecks,
}: name: imageOf: let
  inherit (pkgs) lib;

  smokeTest = pkgs.writeShellApplication {
    name = "smoke-batch-image";
    runtimeInputs = [pkgs.coreutils pkgs.findutils pkgs.gnutar pkgs.gzip pkgs.jq pkgs.proot];
    text = lib.readFile ./smoke-batch-image.sh;
  };

  smokeOf = revision:
    pkgs.runCommand "${name}-image-smoke" {} ''
      ${lib.getExe smokeTest} ${name} ${imageOf revision} ${revision}
      touch "$out"
    '';
in
  imageOf revision
  // {check = smokeOf revisionOfChecks;}
  // lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
    publish = pkgs.writeShellApplication {
      name = "publish-${name}-image";
      runtimeInputs = [pkgs.coreutils pkgs.git pkgs.jq pkgs.skopeo];
      runtimeEnv = {
        BATCH_IMAGE = imageOf revision;
        BATCH_IMAGE_NAME = name;
      };
      derivationArgs.smoke = smokeOf revision;
      text = lib.readFile ./push-image.sh;
    };
  }
