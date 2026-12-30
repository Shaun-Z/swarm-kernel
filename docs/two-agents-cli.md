# Two agents using the kernel CLI

This Unix walkthrough uses a fresh kernel home, two pull-only sessions, and no harness driver. Use one private directory for the operator files and separate private directories for the agents' credentials.

```sh
umask 077
demo=$(mktemp -d)
mkdir "$demo/kernel" "$demo/alice" "$demo/bob"
export SWARM_KERNEL_HOME="$demo/kernel"
swarm-kernel serve &
```

Run `swarm-kernel status` and check that `running` is `true`. Create an operator, copy the returned `principal_id` into `operator`, and set a passphrase at your terminal. Keep the recovery code separately.

```sh
swarm-kernel principal create --kind operator --token-file "$demo/operator"
operator='<principal_id from the result>'
swarm-kernel operator passphrase set --id "$operator"
```

Create a Swarm whose two members can message each other. Review the request summary before approving it. Copy the returned `swarm_id` into `swarm`.

```sh
cat > "$demo/swarm.json" <<'JSON'
{
  "registration": {"locator": "cli-demo", "team_id": "two-agents"},
  "policy": {
    "format": 2,
    "roles": [{"role_id": "worker", "grants": [{"capability": "team.message", "scope": "*"}]}],
    "members": [{"member_id": "alice", "role_id": "worker"}, {"member_id": "bob", "role_id": "worker"}],
    "concurrency": {"pools": {}, "expiry_minutes": 30}
  }
}
JSON
swarm-kernel swarm create --token-file "$demo/operator" --file "$demo/swarm.json"
swarm='<swarm_id from the result>'
swarm-kernel session open --token-file "$demo/operator" --swarm "$swarm" --member alice --out "$demo/alice/credential"
swarm-kernel session open --token-file "$demo/operator" --swarm "$swarm" --member bob --out "$demo/bob/credential"
```

Each `session open` takes one approval and gives the agent a private credential file. Give each agent only its own file. For this walkthrough, act as each member in turn:

```sh
printf '%s\n' '{"to":"bob","summary":"Question","body":"Ready?"}' |
  swarm-kernel agent send --credential-file "$demo/alice/credential"
swarm-kernel agent inbox --credential-file "$demo/bob/credential"
printf '%s\n' '{"to":"alice","summary":"Answer","body":"Yes."}' |
  swarm-kernel agent send --credential-file "$demo/bob/credential"
swarm-kernel agent inbox --credential-file "$demo/alice/credential"
```

To keep Bob's session but renew its credential, approve `credential issue` and rename its complete output over the old file. A running `mcp` process reads the replacement when it needs to authenticate again. Use the old `credential_id` returned by `session open` or listed by `credential list` to revoke the old token.

```sh
swarm-kernel credential issue --token-file "$demo/operator" --swarm "$swarm" --member bob --out "$demo/bob/next"
mv "$demo/bob/next" "$demo/bob/credential"
old_bob='<previous credential_id>'
swarm-kernel credential revoke --token-file "$demo/operator" --swarm "$swarm" --credential "$old_bob"
```
