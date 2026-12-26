{
  bitcoind,
  deployOf,
  elo,
  image,
  linkFarm,
  revision,
  testers,
}:
linkFarm "elo-image-smoke" {
  inherit elo image;
  deploy = deployOf image;
  smoke = testers.runNixOSTest {
    name = "elo-image-smoke";
    requiredFeatures.kvm = false;
    nodes.machine.virtualisation.docker.enable = true;
    testScript = ''
      machine.start()
      machine.wait_for_unit("docker.service")
      machine.succeed("bash -x ${./smoke-image.sh} ${image} ${revision} ${bitcoind}")
    '';
  };
}
