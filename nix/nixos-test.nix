# Boots VMs running the NixOS module and exercises the server protocol the way the client does.
{
  self,
  testers,
  writeShellApplication,
  openssl,
  xxd,
}:

let
  # Prints the X-Auth header for a request: pw-auth VERSION METHOD PATH BODY_FILE KEY, signed with KEY.pem (Ed25519)
  # and, for version 2, KEY-ml-dsa.pem (ML-DSA-65). See AuthProtocol.signingInput and encodeSignature.
  pw-auth = writeShellApplication {
    name = "pw-auth";
    runtimeInputs = [
      openssl
      xxd
    ];
    text = ''
      ts=$(date +%s%3N)
      nonce=$(head -c 16 /dev/urandom | xxd -p)
      body_hash=$(sha256sum < "$4" | cut -d' ' -f1)
      printf 'at.yawk.password/v%s/request\n%s\n%s\n%s\n%s\n%s\n' "$1" "$ts" "$nonce" "$2" "$3" "$body_hash" > /tmp/msg
      if [ "$1" = 1 ]; then
        sig=$(openssl pkeyutl -sign -inkey "$5.pem" -rawin -in /tmp/msg | xxd -p -c 64)
      else
        sig=$({
          openssl pkeyutl -sign -inkey "$5.pem" -rawin -in /tmp/msg
          openssl pkeyutl -sign -inkey "$5-ml-dsa.pem" -rawin -in /tmp/msg
        } | base64 -w0)
      fi
      echo "$ts $nonce $sig"
    '';
  };

  # Creates the keys KEY.pem and KEY-ml-dsa.pem and the registration of version 2 with the salt in SALT_FILE:
  # pw-register KEY SALT_FILE > registration. With "1" as a third argument, the registration of version 1.
  pw-register = writeShellApplication {
    name = "pw-register";
    runtimeInputs = [ openssl ];
    text = ''
      [ -e "$1.pem" ] || openssl genpkey -algorithm ed25519 -out "$1.pem"
      [ -e "$1-ml-dsa.pem" ] || openssl genpkey -algorithm ML-DSA-65 -out "$1-ml-dsa.pem"
      if [ "''${3:-2}" = 1 ]; then
        printf '\x01'
      else
        printf '\x02'
      fi
      cat "$2"
      # the raw keys are the end of the X.509 encoding
      openssl pkey -in "$1.pem" -pubout -outform DER | tail -c 32
      if [ "''${3:-2}" != 1 ]; then
        openssl pkey -in "$1-ml-dsa.pem" -pubout -outform DER | tail -c 1952
      fi
    '';
  };

  common =
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];
      environment.systemPackages = [
        pkgs.curl
        openssl
        xxd
        pw-auth
        pw-register
      ];
      services.password-server = {
        enable = true;
        port = 8081;
      };
      virtualisation.memorySize = 1024;
    };
in
testers.runNixOSTest {
  name = "password-server";

  nodes = {
    # default dataDir, managed through StateDirectory
    machine = common;
    # dataDir outside /var/lib, created through tmpfiles
    custom = {
      imports = [ common ];
      services.password-server.dataDir = "/srv/password";
    };
  };

  testScript = ''
    url = "http://127.0.0.1:8081"

    def status(m, args):
        return m.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' {args}").strip()

    def assert_denied(m, args):
        code = status(m, args)
        assert code == "403", f"expected request to be denied with 403, got status {code}"

    def auth(m, method, path, body_file="/dev/null", key="/tmp/key", version=2):
        return m.succeed(f"pw-auth {version} {method} {path} {body_file} {key}").strip()

    def check_server(m, data_dir):
        m.wait_for_unit("password-server.service")
        m.wait_for_open_port(8081)
        # logs go through logback to the journal
        m.wait_until_succeeds("journalctl -u password-server.service | grep -q 'Startup completed'")

        # not registered yet
        assert status(m, f"{url}/salt") == "404"

        # registration of version 1, as clients made before version 2: install salt, raw Ed25519 public key
        m.succeed("rm -f /tmp/key*.pem /tmp/totp-key*.pem")
        m.succeed("head -c 32 /dev/urandom > /tmp/salt")
        m.succeed("pw-register /tmp/key /tmp/salt 1 > /tmp/reg-v1")
        m.succeed(f"curl -sf -X PUT --data-binary @/tmp/reg-v1 {url}/register")

        # the registration can only be set once
        assert_denied(m, f"-X PUT --data-binary @/tmp/reg-v1 {url}/register")
        m.succeed(f"cmp /tmp/reg-v1 {data_dir}/verifier")
        m.succeed(f"curl -sf {url}/salt | cmp - <(head -c 33 /tmp/reg-v1)")
        h = auth(m, "GET", "/db", version=1)
        assert status(m, f"-H 'X-Auth: {h}' {url}/db") == "404"

        # upgrade to version 2 (Ed25519 + ML-DSA-65), signed with version 1. Then only both signatures are accepted.
        m.succeed("pw-register /tmp/key /tmp/salt > /tmp/reg")
        h = auth(m, "PUT", "/upgrade", "/tmp/reg", version=1)
        m.succeed(f"curl -sf -X PUT -H 'X-Auth: {h}' --data-binary @/tmp/reg {url}/upgrade")
        m.succeed(f"cmp /tmp/reg {data_dir}/verifier")
        m.succeed(f"curl -sf {url}/salt | cmp - <(head -c 33 /tmp/reg)")
        assert_denied(m, f"-H 'X-Auth: {auth(m, 'GET', '/db', version=1)}' {url}/db")

        # signed round trip of a database with a valid header
        m.succeed("{ printf 'PWDB\\x01'; cat /tmp/salt; head -c 1000 /dev/urandom; } > /tmp/db")
        m.succeed(f"curl -sf -X PUT -H 'X-Auth: {auth(m, 'PUT', '/db', '/tmp/db')}' --data-binary @/tmp/db {url}/db")
        m.succeed(f"curl -sf -H 'X-Auth: {auth(m, 'GET', '/db')}' -o /tmp/db-read {url}/db")
        m.succeed("cmp /tmp/db /tmp/db-read")
        # unauthenticated database access is refused
        assert_denied(m, f"{url}/db")
        assert_denied(m, f"-X PUT --data-binary @/tmp/db {url}/db")
        # a signature for GET doesn't authorize a PUT
        assert_denied(m, f"-X PUT -H 'X-Auth: {auth(m, 'GET', '/db')}' --data-binary @/tmp/db {url}/db")
        # requests can't be replayed
        h = auth(m, "GET", "/db")
        m.succeed(f"curl -sf -H 'X-Auth: {h}' -o /dev/null {url}/db")
        assert_denied(m, f"-H 'X-Auth: {h}' {url}/db")

        # the 2FA vault: the same protocol below /totp, with its own registration and key, in dataDir/totp
        assert status(m, f"{url}/totp/salt") == "404"
        m.succeed("head -c 32 /dev/urandom > /tmp/totp-salt")
        m.succeed("pw-register /tmp/totp-key /tmp/totp-salt > /tmp/totp-reg")
        m.succeed(f"curl -sf -X PUT --data-binary @/tmp/totp-reg {url}/totp/register")
        m.succeed(f"cmp /tmp/totp-reg {data_dir}/totp/verifier")
        m.succeed("{ printf 'PWDB\\x01'; cat /tmp/totp-salt; head -c 1000 /dev/urandom; } > /tmp/totp-db")
        h = auth(m, "PUT", "/totp/db", "/tmp/totp-db", "/tmp/totp-key")
        m.succeed(f"curl -sf -X PUT -H 'X-Auth: {h}' --data-binary @/tmp/totp-db {url}/totp/db")
        h = auth(m, "GET", "/totp/db", key="/tmp/totp-key")
        m.succeed(f"curl -sf -H 'X-Auth: {h}' {url}/totp/db | cmp /tmp/totp-db -")
        # the password vault's key doesn't open it, and its database is untouched
        assert_denied(m, f"-H 'X-Auth: {auth(m, 'GET', '/totp/db')}' {url}/totp/db")
        m.succeed(f"curl -sf -H 'X-Auth: {auth(m, 'GET', '/db')}' {url}/db | cmp /tmp/db -")
        m.succeed(f"test \"$(stat -c '%U %a' {data_dir}/totp)\" = 'password 700'")

        # state lives in dataDir: a timestamped copy plus the `latest` link
        m.succeed(f"test -L {data_dir}/latest")
        m.succeed(f"cmp /tmp/db {data_dir}/latest")
        m.succeed(f"find {data_dir} -maxdepth 1 -type f -name '????-??-??T*Z' | grep -q .")
        m.succeed(f"test \"$(stat -c '%U %a' {data_dir})\" = 'password 700'")
        m.succeed(f"test \"$(stat -c '%a' {data_dir}/verifier)\" = '600'")

        # a normal stop is not a failure
        m.succeed("systemctl stop password-server.service")
        m.fail("systemctl is-failed password-server.service")

    start_all()
    with subtest("default dataDir"):
        check_server(machine, "/var/lib/password")
    with subtest("custom dataDir"):
        check_server(custom, "/srv/password")
  '';
}
