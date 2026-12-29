# The module's service serves its lists, and only the blockmerge group can use its socket.
{ module }:
{
  name = "blockmerge";

  # The test framework's package set is read-only, but the module adds an overlay.
  node.pkgsReadOnly = false;

  nodes.machine = {
    imports = [ module ];

    services.blockmerge = {
      enable = true;
      settings = {
        output.lists = [ "scanners" ];
        schedule.interval = "1h";
        blocklists = [
          {
            name = "feed";
            lists = [ "scanners" ];
            net_list = [ "192.0.2.0/24" ];
          }
        ];
        api = {
          lists = [ "127.0.0.1:8080" ];
          full = [ "unix:/run/blockmerge/api.sock" ];
        };
      };
    };

    users.users.member = {
      isNormalUser = true;
      extraGroups = [ "blockmerge" ];
    };
    users.users.other.isNormalUser = true;
  };

  testScript = ''
    import json

    def ask(user):
        return (
            f"su {user} -s /bin/sh -c 'curl -sS --fail --unix-socket"
            " /run/blockmerge/api.sock http://localhost/v1/lookup?ip=192.0.2.1'"
        )

    machine.wait_for_unit("blockmerge.service")
    machine.wait_until_succeeds("curl -sS --fail http://127.0.0.1:8080/scanners.txt | grep -x 192.0.2.0/24")
    machine.fail("curl -sS --fail http://127.0.0.1:8080/v1/health")

    answer = json.loads(machine.succeed(ask("member")))
    assert answer["lists"][0]["name"] == "scanners", answer
    machine.fail(ask("other"))

    machine.succeed("systemctl restart blockmerge.service")
    machine.wait_until_succeeds(ask("member"))
    machine.succeed("systemctl stop blockmerge.service")
    machine.fail("journalctl -u blockmerge.service | grep -iE 'error|cannot'")
  '';
}
