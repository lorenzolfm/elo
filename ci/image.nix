{
  bitcoind,
  image,
  revision,
  testers,
}:
testers.runNixOSTest {
  name = "elo-image-smoke";
  requiredFeatures.kvm = false;
  nodes.machine.virtualisation.docker.enable = true;
  testScript = ''
    machine.start()
    machine.wait_for_unit("docker.service")
    machine.succeed("bash -x ${./smoke-image.sh} ${image} ${revision} ${bitcoind}")
  '';
}
